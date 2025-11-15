#!/usr/bin/env python3
"""
Certificate Manager for RES Blue/Green Deployments

Manages SSL/TLS certificates for RES (Research and Engineering Studio) blue/green
deployments using AWS Certificate Manager (ACM). Creates a single wildcard certificate
that serves both web application and VDI (Virtual Desktop Interface) needs.

Features:
- Creates ACM wildcard certificates with export capability
- Handles DNS validation via Route53
- Exports and decrypts certificate private keys
- Stores certificates and keys in AWS Secrets Manager for both blue and green environments
- Single wildcard certificate covers web application and VDI hosts
- Supports automatic certificate renewal monitoring via EventBridge
"""

import logging
import re
import secrets
import string
import sys
import time
from typing import Dict, List, Optional

import boto3
import click
from botocore.exceptions import ClientError
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization


# ANSI color codes
class Colors:
    """ANSI color codes for terminal output"""

    HEADER = "\033[95m"
    OKBLUE = "\033[94m"
    OKCYAN = "\033[96m"
    OKGREEN = "\033[92m"
    WARNING = "\033[93m"
    FAIL = "\033[91m"
    ENDC = "\033[0m"
    BOLD = "\033[1m"
    UNDERLINE = "\033[4m"


# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)


def validate_environment_name(ctx, param, value):
    """Validate RES environment name according to requirements."""
    if not value.startswith("res-"):
        raise click.BadParameter("Environment name must start with 'res-'")

    if re.search(r"[A-Z]", value):
        raise click.BadParameter("Environment name must NOT contain capital letters")

    if len(value) > 11:
        raise click.BadParameter(
            "Environment name must not be longer than 11 characters"
        )

    return value


class RESCertificateManager:
    """Manages ACM certificates with export capability for RES VDI"""

    def __init__(
        self, domain: str, blue_env: str, green_env: str, region: Optional[str] = None
    ):
        """
        Initialize RES Certificate Manager

        Args:
            domain: Base domain name (e.g., yourresdomain.com)
            blue_env: Blue environment name
            green_env: Green environment name
            region: AWS region (defaults to session region)
        """
        self.domain = domain
        self.blue_env = blue_env
        self.green_env = green_env
        self.region = region or boto3.Session().region_name

        self.acm_client = boto3.client("acm", region_name=self.region)
        self.secrets_client = boto3.client("secretsmanager", region_name=self.region)
        self.route53_client = boto3.client("route53")
        self.events_client = boto3.client("events", region_name=self.region)

    def _request_certificate(
        self,
        fqdn: str,
        env_name: str,
        subject_alternative_names: Optional[list] = None,
        enable_export: bool = False,
        tags: Optional[list] = None,
    ) -> str:
        """
        Request an ACM certificate (internal method)
        Checks for existing certificates before creating new ones

        Args:
            fqdn: Fully qualified domain name (can be wildcard like *.domain.com)
            env_name: Environment name for tagging
            subject_alternative_names: Optional list of SANs for the certificate
            enable_export: Enable export capability for the certificate (default: False)
                          Should be enabled for VDI certificates, disabled for web certificates
            tags: Optional list of tags to apply to the certificate (default: None)
                  If not provided, default tags will be generated

        Returns:
            Certificate ARN
        """
        logger.info(f"Requesting ACM certificate for {fqdn}")

        # Check if a certificate already exists for this domain
        logger.info(f"Checking for existing certificates for {fqdn}...")
        existing_cert = self._find_existing_certificate(fqdn, subject_alternative_names)

        if existing_cert:
            logger.info(f"Found existing certificate: {existing_cert}")
            cert_details = self.acm_client.describe_certificate(
                CertificateArn=existing_cert
            )
            logger.info(f"Certificate status: {cert_details['Certificate']['Status']}")
            return existing_cert

        logger.info("No existing certificate found, requesting new certificate...")

        try:
            # Prepare request parameters
            request_params = {
                "DomainName": fqdn,
                "ValidationMethod": "DNS",
                "Options": {
                    "CertificateTransparencyLoggingPreference": "ENABLED",
                    "Export": "ENABLED" if enable_export else "DISABLED",
                },
            }

            if tags:
                request_params["Tags"] = tags

            # Set key algorithm based on export requirement
            # RSA_2048 supports export, EC-based algorithms do not
            if enable_export:
                request_params["KeyAlgorithm"] = "RSA_2048"
                logger.info("Certificate will support export (RSA_2048)")

            # Add SANs if provided
            if subject_alternative_names:
                request_params["SubjectAlternativeNames"] = subject_alternative_names
                logger.info(f"Including SANs: {subject_alternative_names}")

            # Request certificate with DNS validation and export enabled
            response = self.acm_client.request_certificate(**request_params)

            cert_arn = response["CertificateArn"]
            logger.info(f"Certificate requested successfully: {cert_arn}")
            return cert_arn

        except ClientError as e:
            logger.error(f"Failed to request certificate: {str(e)}")
            raise

    def _find_existing_certificate(
        self, domain_name: str, sans: Optional[list] = None
    ) -> Optional[str]:
        """
        Check if a certificate already exists for the given domain and SANs

        Args:
            domain_name: Primary domain name
            sans: Optional list of Subject Alternative Names

        Returns:
            Certificate ARN if found, None otherwise
        """
        try:
            paginator = self.acm_client.get_paginator("list_certificates")
            for page in paginator.paginate(
                CertificateStatuses=["PENDING_VALIDATION", "ISSUED"]
            ):
                for cert_summary in page["CertificateSummaryList"]:
                    cert_arn = cert_summary["CertificateArn"]

                    # Get detailed certificate information
                    cert_details = self.acm_client.describe_certificate(
                        CertificateArn=cert_arn
                    )
                    cert = cert_details["Certificate"]

                    # Check if this certificate matches our domain requirements
                    cert_domain = cert.get("DomainName")
                    cert_sans = set(cert.get("SubjectAlternativeNames", []))

                    # Check if domain matches
                    if cert_domain != domain_name:
                        continue

                    # If no SANs specified, just match on domain
                    if not sans:
                        return cert_arn

                    # If SANs specified, check if all required SANs are present
                    required_sans = set(sans) if sans else set()
                    if required_sans.issubset(cert_sans):
                        return cert_arn

        except Exception as e:
            logger.warning(f"Error checking for existing certificates: {str(e)}")
            logger.info("Proceeding to request new certificate...")

        return None

    def _get_dns_validation_records(self, cert_arn: str) -> List[Dict[str, str]]:
        """
        Get all DNS validation records for certificate (internal method)

        Args:
            cert_arn: Certificate ARN

        Returns:
            List of dictionaries with Name, Value, and Type for each DNS record
        """
        logger.info("Retrieving DNS validation records")

        max_attempts = 30
        for attempt in range(max_attempts):
            try:
                response = self.acm_client.describe_certificate(CertificateArn=cert_arn)

                cert = response["Certificate"]

                if (
                    "DomainValidationOptions" in cert
                    and cert["DomainValidationOptions"]
                ):
                    records = []
                    # Collect all validation records from all domain validation options
                    for validation_option in cert["DomainValidationOptions"]:
                        if "ResourceRecord" in validation_option:
                            record = validation_option["ResourceRecord"]
                            # Avoid duplicates (ACM may use same record for multiple domains)
                            record_dict = {
                                "Name": record["Name"],
                                "Value": record["Value"],
                                "Type": record["Type"],
                            }
                            if record_dict not in records:
                                records.append(record_dict)
                                logger.info(
                                    f"DNS validation record: {record['Name']} -> {record['Value']}"
                                )

                    if records:
                        logger.info(
                            f"Found {len(records)} unique DNS validation record(s)"
                        )
                        return records

                logger.debug(
                    f"Validation records not ready yet, attempt {attempt + 1}/{max_attempts}"
                )
                time.sleep(2)

            except ClientError as e:
                logger.error(f"Error retrieving certificate details: {str(e)}")
                raise

        raise TimeoutError("Timed out waiting for DNS validation records")

    def _create_dns_validation_records(self, dns_records: List[Dict[str, str]]) -> bool:
        """
        Create DNS validation records in Route53 (internal method)

        Args:
            dns_records: List of DNS record details (Name, Value, Type)

        Returns:
            True if all records created successfully, False otherwise
        """
        if not dns_records:
            logger.warning("No DNS validation records to create")
            return False

        logger.info(f"Creating {len(dns_records)} DNS validation record(s)")
        all_successful = True

        for dns_record in dns_records:
            # Extract the domain from the validation record name
            # For _xxx.domain.com, we want to find the hosted zone for domain.com
            record_name = dns_record["Name"].rstrip(".")

            # Try to find matching hosted zone
            hosted_zone_id = None

            try:
                # List all hosted zones
                paginator = self.route53_client.get_paginator("list_hosted_zones")

                for page in paginator.paginate():
                    for zone in page["HostedZones"]:
                        zone_name = zone["Name"].rstrip(".")

                        # Check if the record name ends with this zone name
                        if record_name.endswith(zone_name):
                            hosted_zone_id = zone["Id"].split("/")[-1]
                            logger.info(
                                f"Found matching hosted zone: {zone_name} ({hosted_zone_id})"
                            )
                            break

                    if hosted_zone_id:
                        break

                if not hosted_zone_id:
                    logger.warning(f"No hosted zone found for {record_name}")
                    logger.warning(
                        "You will need to manually create the DNS validation record:"
                    )
                    logger.warning(f"  Name: {dns_record['Name']}")
                    logger.warning(f"  Type: {dns_record['Type']}")
                    logger.warning(f"  Value: {dns_record['Value']}")
                    all_successful = False
                    continue

                # Create the validation record
                logger.info(f"Creating DNS validation record in zone {hosted_zone_id}")

                self.route53_client.change_resource_record_sets(
                    HostedZoneId=hosted_zone_id,
                    ChangeBatch={
                        "Changes": [
                            {
                                "Action": "UPSERT",
                                "ResourceRecordSet": {
                                    "Name": dns_record["Name"],
                                    "Type": dns_record["Type"],
                                    "TTL": 300,
                                    "ResourceRecords": [{"Value": dns_record["Value"]}],
                                },
                            }
                        ]
                    },
                )

                logger.info("DNS validation record created successfully")

            except ClientError as e:
                logger.error(f"Failed to create DNS record: {str(e)}")
                logger.warning(
                    "You may need to manually create the DNS validation record:"
                )
                logger.warning(f"  Name: {dns_record['Name']}")
                logger.warning(f"  Type: {dns_record['Type']}")
                logger.warning(f"  Value: {dns_record['Value']}")
                all_successful = False

        return all_successful

    def _wait_for_certificate_validation(self, cert_arn: str, timeout: int = 600):
        """
        Wait for certificate to be validated and issued (internal method)

        Args:
            cert_arn: Certificate ARN
            timeout: Maximum time to wait in seconds
        """
        logger.info(f"Waiting for certificate validation (timeout: {timeout}s)")

        start_time = time.time()

        while time.time() - start_time < timeout:
            try:
                response = self.acm_client.describe_certificate(CertificateArn=cert_arn)

                status = response["Certificate"]["Status"]
                logger.debug(f"Certificate status: {status}")

                if status == "ISSUED":
                    logger.info("Certificate issued successfully")
                    return
                elif status == "FAILED":
                    failure_reason = response["Certificate"].get(
                        "FailureReason", "Unknown"
                    )
                    raise Exception(f"Certificate validation failed: {failure_reason}")

                time.sleep(10)

            except ClientError as e:
                logger.error(f"Error checking certificate status: {str(e)}")
                raise

        raise TimeoutError(f"Certificate validation timed out after {timeout} seconds")

    def _export_certificate(self, cert_arn: str) -> Dict[str, str]:
        """
        Export certificate and private key from ACM and decrypt the private key (internal method)

        Args:
            cert_arn: Certificate ARN

        Returns:
            Dictionary with Certificate, CertificateChain, and PrivateKey (unencrypted)
        """
        logger.info("Exporting certificate from ACM")

        # Generate a temporary passphrase for export (ACM requires it)
        temp_passphrase = self._generate_temporary_passphrase()

        try:
            response = self.acm_client.export_certificate(
                CertificateArn=cert_arn, Passphrase=temp_passphrase.encode("utf-8")
            )

            logger.info("Certificate exported successfully")

            # Decrypt the private key
            encrypted_private_key = response["PrivateKey"].encode("utf-8")
            decrypted_private_key = self._decrypt_private_key(
                encrypted_private_key, temp_passphrase
            )

            return {
                "Certificate": response["Certificate"],
                "CertificateChain": response["CertificateChain"],
                "PrivateKey": decrypted_private_key,
            }

        except ClientError as e:
            logger.error(f"Failed to export certificate: {str(e)}")
            raise

    def _generate_temporary_passphrase(self, length: int = 32) -> str:
        """
        Generate a secure temporary passphrase for ACM export

        Args:
            length: Length of the passphrase

        Returns:
            Random passphrase string
        """
        alphabet = string.ascii_letters + string.digits + string.punctuation
        return "".join(secrets.choice(alphabet) for _ in range(length))

    def _decrypt_private_key(self, encrypted_key: bytes, passphrase: str) -> str:
        """
        Decrypt a PEM-encrypted private key

        Args:
            encrypted_key: Encrypted private key in PEM format
            passphrase: Passphrase used to encrypt the key

        Returns:
            Unencrypted private key in PEM format as string
        """
        logger.debug("Decrypting private key")

        try:
            # Load the encrypted private key
            private_key = serialization.load_pem_private_key(
                encrypted_key,
                password=passphrase.encode("utf-8"),
                backend=default_backend(),
            )

            # Serialize the private key without encryption
            unencrypted_key = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )

            logger.debug("Private key decrypted successfully")
            return unencrypted_key.decode("utf-8")

        except Exception as e:
            logger.error(f"Failed to decrypt private key: {str(e)}")
            raise

    def _store_secrets(
        self,
        cert_data: Dict[str, str],
        cert_arn: str,
        env_name: str,
        tags: Optional[list] = None,
    ) -> Dict[str, str]:
        """
        Store certificate and private key in Secrets Manager (internal method)

        Args:
            cert_data: Dictionary with Certificate, CertificateChain, and PrivateKey
            cert_arn: Certificate ARN
            env_name: Environment name for naming
            tags: Optional list of tags for the secrets (default: empty list)

        Returns:
            Dictionary with PrivateKeySecretArn and CertificateSecretArn
        """
        logger.info("Storing certificate data in Secrets Manager")

        # Use provided tags or empty list
        if tags is None:
            tags = []

        secret_arns = {}

        # Store private key
        private_key_name = f"{env_name}-vdi-private-key"
        try:
            # Try to create the secret
            response = self.secrets_client.create_secret(
                Name=private_key_name,
                Description=f"VDI private key for {env_name} environment",
                SecretString=cert_data["PrivateKey"],
                Tags=tags,
            )
            secret_arns["PrivateKeySecretARNforVDI"] = response["ARN"]
            logger.info(f"Private key secret created: {response['ARN']}")

        except self.secrets_client.exceptions.ResourceExistsException:
            # Secret exists, update it
            logger.info(f"Secret {private_key_name} exists, updating...")
            response = self.secrets_client.put_secret_value(
                SecretId=private_key_name, SecretString=cert_data["PrivateKey"]
            )
            # Get the ARN
            describe_response = self.secrets_client.describe_secret(
                SecretId=private_key_name
            )
            secret_arns["PrivateKeySecretARNforVDI"] = describe_response["ARN"]
            logger.info(f"Private key secret updated: {describe_response['ARN']}")

        # Store certificate (certificate + chain)
        full_certificate = (
            cert_data["Certificate"] + "\n" + cert_data["CertificateChain"]
        )
        certificate_name = f"{env_name}-vdi-certificate"

        try:
            # Try to create the secret
            response = self.secrets_client.create_secret(
                Name=certificate_name,
                Description=f"VDI certificate for {env_name} environment",
                SecretString=full_certificate,
                Tags=tags,
            )
            secret_arns["CertificateSecretARNforVDI"] = response["ARN"]
            logger.info(f"Certificate secret created: {response['ARN']}")

        except self.secrets_client.exceptions.ResourceExistsException:
            # Secret exists, update it
            logger.info(f"Secret {certificate_name} exists, updating...")
            response = self.secrets_client.put_secret_value(
                SecretId=certificate_name, SecretString=full_certificate
            )
            # Get the ARN
            describe_response = self.secrets_client.describe_secret(
                SecretId=certificate_name
            )
            secret_arns["CertificateSecretARNforVDI"] = describe_response["ARN"]
            logger.info(f"Certificate secret updated: {describe_response['ARN']}")

        return secret_arns

    def _get_lambda_function_arn(self) -> Optional[str]:
        """
        Retrieve the Lambda function ARN from CloudFormation exports

        Returns:
            Lambda function ARN if found, None otherwise
        """
        try:
            cfn_client = boto3.client("cloudformation", region_name=self.region)

            # Try to find the Lambda function ARN from CloudFormation exports
            # The export name follows the pattern: {StackName}-VDICertRenewalFunctionArn
            exports = cfn_client.list_exports()

            for export in exports.get("Exports", []):
                if "VDICertRenewalFunctionArn" in export["Name"]:
                    logger.info(
                        f"Found Lambda function ARN from export: {export['Name']}"
                    )
                    return export["Value"]

            # If not found in exports, try to find by function name pattern
            lambda_client = boto3.client("lambda", region_name=self.region)
            functions = lambda_client.list_functions()

            for function in functions.get("Functions", []):
                if "vdi-cert-renewal" in function["FunctionName"].lower():
                    logger.info(
                        f"Found Lambda function by name: {function['FunctionName']}"
                    )
                    return function["FunctionArn"]

            logger.warning("Could not find VDI certificate renewal Lambda function")
            return None

        except Exception as e:
            logger.warning(f"Failed to retrieve Lambda function ARN: {str(e)}")
            return None

    def _create_event_bridge_rule(self, target_env: str, certs: List[str]):
        """
        Create EventBridge rule for automatic secret updates on certificate renewal

        Args:
            target_env: Environment identifier for naming (e.g., 'blue', 'green', 'blue-green')
            certs: List of certificate ARNs to monitor
        """
        logger.info("Creating EventBridge rule for automatic renewal updates")
        try:
            rule_name = f"res-vdi-acm-renewal-listener-{target_env}"
            rule_description = (
                "Listens for ACM certificate renewals for RES VDI certificate"
            )

            # Event pattern to match ACM Certificate Available events with RENEWAL action
            event_pattern = {
                "source": ["aws.acm"],
                "detail-type": ["ACM Certificate Available"],
                "resources": certs,
                "detail": {
                    "Action": "RenewCertificate",
                },
            }

            # Create or update the rule
            try:
                self.events_client.put_rule(
                    Name=rule_name,
                    Description=rule_description,
                    EventPattern=str(event_pattern).replace("'", '"'),
                    State="ENABLED",
                    Tags=[
                        {
                            "Key": "res:ModuleName",
                            "Value": "virtual-desktop-controller",
                        },
                        {
                            "Key": "Purpose",
                            "Value": "ACM Certificate Renewal Monitoring",
                        },
                    ],
                )
                logger.info(f"EventBridge rule created/updated: {rule_name}")

                # Try to find and add Lambda as target
                function_arn = self._get_lambda_function_arn()

                if function_arn:
                    self.events_client.put_targets(
                        Rule=rule_name,
                        Targets=[
                            {
                                "Id": "1",
                                "Arn": function_arn,
                            }
                        ],
                    )
                    logger.info("Added Lambda as EventBridge target")
                else:
                    logger.warning(
                        "Lambda function ARN not found. EventBridge rule created but has no target."
                    )
                    logger.warning(
                        "You may need to manually add the Lambda target or monitor certificate renewals."
                    )

            except Exception as rule_error:
                logger.warning(f"Failed to create EventBridge rule: {str(rule_error)}")
                logger.warning("You may need to manually monitor certificate renewals")

        except Exception as eb_error:
            logger.warning(f"EventBridge setup failed: {str(eb_error)}")
            logger.warning(
                "Certificate update succeeded, but automatic renewal monitoring could not be set up"
            )

    def _print_summary(self, results: Dict[str, Dict[str, str]]):
        """Print deployment summary for VDI certificates with color coding"""
        print("\n" + Colors.BOLD + "=" * 80)
        print("RES VDI CERTIFICATE DEPLOYMENT SUMMARY")
        print("=" * 80 + Colors.ENDC)

        for environment in ["blue", "green"]:
            if environment in results:
                # Color code environment name
                env_color = Colors.OKBLUE if environment == "blue" else Colors.OKGREEN
                print(
                    f"\n{env_color}{Colors.BOLD}{environment.upper()} Environment:{Colors.ENDC}"
                )
                result = results[environment]

                if result.get("Status") == "ISSUED":
                    print(
                        f"  {Colors.OKGREEN}✓ Status: {result['Status']}{Colors.ENDC}"
                    )
                    print(
                        f"  ACMCertificateARNforWebApp: {Colors.OKCYAN}{result['CertificateArn']}{Colors.ENDC}"
                    )
                    if "PrivateKeySecretARNforVDI" in result:
                        print(
                            f"  PrivateKeySecretARNforVDI: {Colors.OKCYAN}{result['PrivateKeySecretARNforVDI']}{Colors.ENDC}"
                        )
                    if "CertificateSecretARNforVDI" in result:
                        print(
                            f"  CertificateSecretARNforVDI: {Colors.OKCYAN}{result['CertificateSecretARNforVDI']}{Colors.ENDC}"
                        )
                elif result.get("Status") == "PENDING_VALIDATION":
                    print(
                        f"  {Colors.WARNING}⚠ Status: {result['Status']}{Colors.ENDC}"
                    )
                    print(
                        f"  Certificate ARN: {Colors.OKCYAN}{result['CertificateArn']}{Colors.ENDC}"
                    )
                    print(
                        f"  {Colors.WARNING}Action Required: Complete DNS validation{Colors.ENDC}"
                    )
                    if "DNSRecords" in result:
                        print(
                            f"\n  {Colors.BOLD}DNS Validation Records to Create:{Colors.ENDC}"
                        )
                        for i, record in enumerate(result["DNSRecords"], 1):
                            print(f"    {Colors.BOLD}Record {i}:{Colors.ENDC}")
                            print(
                                f"      Name:  {Colors.OKCYAN}{record['Name']}{Colors.ENDC}"
                            )
                            print(f"      Type:  {record['Type']}")
                            print(
                                f"      Value: {Colors.OKCYAN}{record['Value']}{Colors.ENDC}"
                            )
                else:
                    print(
                        f"  {Colors.FAIL}✗ Status: {result.get('Status', 'UNKNOWN')}{Colors.ENDC}"
                    )
                    if "Error" in result:
                        print(f"  {Colors.FAIL}Error: {result['Error']}{Colors.ENDC}")

        print(Colors.BOLD + "=" * 80 + Colors.ENDC)

    def deploy_certificate(
        self,
        fqdn: str,
        env_name: str,
        auto_validate: bool = False,
        subject_alternative_names: Optional[list] = None,
        enable_export: bool = False,
        tags: Optional[list] = None,
    ) -> Dict[str, str]:
        """
        Deploy a certificate with request and validation workflow

        Args:
            fqdn: Fully qualified domain name
            env_name: RES environment name for tagging
            auto_validate: Automatically create DNS validation records
            subject_alternative_names: Optional list of SANs for the certificate
            enable_export: Enable export capability for the certificate (for VDI only)
            tags: Optional list of tags to apply to the certificate

        Returns:
            Dictionary with CertificateArn and Status
        """
        # Step 1: Request certificate
        cert_arn = self._request_certificate(
            fqdn, env_name, subject_alternative_names, enable_export, tags
        )

        # Step 2: Get DNS validation records
        dns_records = self._get_dns_validation_records(cert_arn)

        # Step 3: Create DNS validation records if auto_validate is enabled
        if auto_validate:
            success = self._create_dns_validation_records(dns_records)

            if success:
                # Step 4: Wait for validation
                self._wait_for_certificate_validation(cert_arn)
            else:
                logger.warning(
                    "Auto-validation failed. Please manually create the DNS records and validate."
                )
                logger.warning(f"Certificate ARN: {cert_arn}")
                logger.warning("After creating the DNS records, run this script again.")
                return {
                    "CertificateArn": cert_arn,
                    "Status": "PENDING_VALIDATION",
                    "DNSRecords": dns_records,
                }
        else:
            logger.info(
                "Auto-validation disabled. Please create the following DNS record(s):"
            )
            for i, dns_record in enumerate(dns_records, 1):
                logger.info(f"  Record {i}:")
                logger.info(f"    Name: {dns_record['Name']}")
                logger.info(f"    Type: {dns_record['Type']}")
                logger.info(f"    Value: {dns_record['Value']}")
            logger.info(f"Certificate ARN: {cert_arn}")
            return {
                "CertificateArn": cert_arn,
                "Status": "PENDING_VALIDATION",
                "DNSRecords": dns_records,
            }

        return {
            "CertificateArn": cert_arn,
            "Status": "ISSUED",
        }

    def deploy_web_certificate(
        self,
        env_name: str,
        auto_validate: bool = False,
    ) -> Dict[str, str]:
        """
        Deploy web application wildcard certificate for *.domain with SANs for *.blue.domain and *.green.domain

        This wildcard certificate is also exported and stored in Secrets Manager for VDI use,
        eliminating the need for separate VDI certificates.

        Args:
            env_name: RES environment name for tagging (not used for blue/green naming)
            auto_validate: Automatically create DNS validation records

        Returns:
            Dictionary with CertificateArn, Status, and Secret ARNs for both blue and green environments
        """
        wildcard_domain = f"*.{self.domain}"
        sans = [f"*.blue.{self.domain}", f"*.green.{self.domain}"]

        logger.info("=" * 80)
        logger.info("Processing WILDCARD certificate for blue/green environments")
        logger.info(f"Primary Domain: {wildcard_domain}")
        logger.info(f"SANs: {', '.join(sans)}")
        logger.info(f"Blue Environment: {self.blue_env}")
        logger.info(f"Green Environment: {self.green_env}")
        logger.info("=" * 80)

        # Deploy with export ENABLED for web certificates (can be used for VDI)
        result = self.deploy_certificate(
            wildcard_domain, env_name, auto_validate, sans, enable_export=True
        )

        if result.get("Status") == "PENDING_VALIDATION":
            return result

        if result.get("Status") == "ISSUED":
            cert_arn = result["CertificateArn"]
            logger.info("WILDCARD Certificate Results:")
            logger.info(f"  Certificate ARN: {cert_arn}")

            # Export certificate from ACM
            logger.info("Exporting wildcard certificate for VDI use")
            cert_data = self._export_certificate(cert_arn)

            # Store in Secrets Manager for BLUE environment with VDI tags
            logger.info(f"Storing certificate in Secrets Manager for {self.blue_env}")
            blue_vdi_tags = [
                {"Key": "res:EnvironmentName", "Value": self.blue_env},
                {"Key": "res:ModuleName", "Value": "virtual-desktop-controller"},
            ]
            blue_secret_arns = self._store_secrets(
                cert_data, cert_arn, self.blue_env, blue_vdi_tags
            )

            # Store in Secrets Manager for GREEN environment with VDI tags
            logger.info(f"Storing certificate in Secrets Manager for {self.green_env}")
            green_vdi_tags = [
                {"Key": "res:EnvironmentName", "Value": self.green_env},
                {"Key": "res:ModuleName", "Value": "virtual-desktop-controller"},
            ]
            green_secret_arns = self._store_secrets(
                cert_data, cert_arn, self.green_env, green_vdi_tags
            )

            # Create EventBridge rule for certificate renewal monitoring
            logger.info("Creating EventBridge rule for automatic renewal updates")
            self._create_event_bridge_rule("blue-green", [cert_arn])

            # Update result with secret ARNs
            result["BluePrivateKeySecretARNforVDI"] = blue_secret_arns[
                "PrivateKeySecretARNforVDI"
            ]
            result["BlueCertificateSecretARNforVDI"] = blue_secret_arns[
                "CertificateSecretARNforVDI"
            ]
            result["GreenPrivateKeySecretARNforVDI"] = green_secret_arns[
                "PrivateKeySecretARNforVDI"
            ]
            result["GreenCertificateSecretARNforVDI"] = green_secret_arns[
                "CertificateSecretARNforVDI"
            ]

            logger.info("Blue Environment VDI Secrets:")
            logger.info(
                f"  Private Key Secret ARN: {result['BluePrivateKeySecretARNforVDI']}"
            )
            logger.info(
                f"  Certificate Secret ARN: {result['BlueCertificateSecretARNforVDI']}"
            )
            logger.info("Green Environment VDI Secrets:")
            logger.info(
                f"  Private Key Secret ARN: {result['GreenPrivateKeySecretARNforVDI']}"
            )
            logger.info(
                f"  Certificate Secret ARN: {result['GreenCertificateSecretARNforVDI']}"
            )

        return result

    def deploy_vdi_certificate(self, target_env: str, auto_validate: bool = False):
        """
        Deploy VDI certificate(s) for specified environment(s) with export and Secrets Manager storage

        Args:
            target_env: Which environment to deploy - "blue", "green", or "both"
            auto_validate: Automatically create DNS validation records
        """
        results = {}

        env_mapping = {
            "blue": self.blue_env,
            "green": self.green_env,
        }

        # Determine which environments to deploy
        if target_env == "both":
            environments_to_deploy = ["blue", "green"]
        else:
            environments_to_deploy = [target_env]

        certs = []
        for environment in environments_to_deploy:
            env_name = env_mapping[environment]

            # Extract environment color from env_name (e.g., "res-blue" -> "blue")
            if env_name.startswith("res-"):
                env_color = env_name.split("-", 1)[1]
            else:
                env_color = env_name

            fqdn = f"{env_color}.{self.domain}"

            logger.info("=" * 80)
            logger.info(
                f"Processing VDI certificate for {env_color.upper()} environment"
            )
            logger.info(f"FQDN: {fqdn}")
            logger.info(f"RES Environment Name: {env_name}")
            logger.info("=" * 80)

            try:
                # Step 1: Deploy certificate with export enabled for VDI
                result = self.deploy_certificate(
                    fqdn, env_name, auto_validate, enable_export=True
                )

                if result.get("Status") == "PENDING_VALIDATION":
                    results[environment] = result
                    continue

                # Step 2: Export certificate from ACM
                cert_arn = result["CertificateArn"]
                certs.append(cert_arn)
                logger.info("Exporting certificate for VDI use")
                cert_data = self._export_certificate(cert_arn)

                # Step 3: Store in Secrets Manager with VDI tags
                logger.info("Storing certificate in Secrets Manager")
                vdi_tags = [
                    {"Key": "res:EnvironmentName", "Value": env_name},
                    {"Key": "res:ModuleName", "Value": "virtual-desktop-controller"},
                ]
                secret_arns = self._store_secrets(
                    cert_data, cert_arn, env_name, vdi_tags
                )

                # Update result with secret ARNs
                result["PrivateKeySecretARNforVDI"] = secret_arns[
                    "PrivateKeySecretARNforVDI"
                ]
                result["CertificateSecretARNforVDI"] = secret_arns[
                    "CertificateSecretARNforVDI"
                ]
                results[environment] = result

                logger.info(f"{env_color.upper()} Environment Results:")
                logger.info(f"  Certificate ARN: {result['CertificateArn']}")
                logger.info(
                    f"  Private Key Secret ARN: {result['PrivateKeySecretARNforVDI']}"
                )
                logger.info(
                    f"  Certificate Secret ARN: {result['CertificateSecretARNforVDI']}"
                )

            except Exception as e:
                logger.error(f"Failed to process {environment} environment: {str(e)}")
                results[environment] = {"Status": "FAILED", "Error": str(e)}

        self._create_event_bridge_rule(target_env, certs)

        # Print summary
        self._print_summary(results)


@click.group()
def cli():
    """RES Blue/Green Manager

    This tool provides commands for managing certificates and CNAME records:
    - cert: Creates wildcard certificates for RES web application and VDI (exports to Secrets Manager)
    - vdi: (DEPRECATED) Creates individual certificates for Virtual Desktop Interface (use 'cert' instead)
    - cname: Manages CNAME records for blue/green deployments
    """
    pass


@cli.command()
@click.pass_context
@click.option(
    "--domain",
    "-d",
    required=True,
    help="Base domain name (e.g., yourresdomain.com)",
)
@click.option(
    "--blue-env",
    default="res-blue",
    callback=validate_environment_name,
    help="Blue environment name (default: res-blue)",
)
@click.option(
    "--green-env",
    default="res-green",
    callback=validate_environment_name,
    help="Green environment name (default: res-green)",
)
@click.option(
    "--auto-validate",
    is_flag=True,
    help="Automatically create DNS validation records in Route53 (default: print records for manual setup)",
)
@click.option(
    "--region",
    help="AWS region (defaults to session region)",
)
@click.option(
    "--verbose",
    "-v",
    is_flag=True,
    help="Enable verbose logging (DEBUG level)",
)
@click.option(
    "--quiet",
    "-q",
    is_flag=True,
    help="Suppress all logging except errors",
)
def cert(
    ctx,
    domain: str,
    blue_env: str,
    green_env: str,
    auto_validate: bool,
    region: Optional[str],
    verbose: bool,
    quiet: bool,
):
    """Create wildcard certificate for RES web application and VDI.

    Creates a wildcard certificate (*.domain) with SANs for *.blue.domain
    and *.green.domain. This certificate is used for both the RES web application
    AND exported to Secrets Manager for VDI use in both blue and green environments.

    This eliminates the need for separate VDI certificates, as the wildcard
    certificate covers both blue.domain and green.domain.

    The certificates are validated via DNS. By default, the script will
    display the DNS validation records for manual creation. Use --auto-validate
    to automatically create validation records in Route53.

    Note: Private keys are stored unencrypted in Secrets Manager as
    Secrets Manager provides encryption at rest.

    Examples:

        # Deploy wildcard certificate for web application and VDI
        res-blue-green cert --domain yourdomain.com

        # Deploy with auto-validation
        res-blue-green cert --domain yourdomain.com --auto-validate

        # Deploy with custom environment names and region
        res-blue-green cert --domain yourdomain.com --blue-env res-prod --green-env res-prod-green --region us-west-2
    """
    # Adjust logging level based on flags
    if quiet:
        logging.getLogger().setLevel(logging.ERROR)
    elif verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    logger.info("Starting RES Web Certificate Deployment with ACM")
    logger.info(f"Domain: {domain}")
    logger.info(f"Blue Environment: {blue_env}")
    logger.info(f"Green Environment: {green_env}")
    logger.info(f"Auto-validate: {auto_validate}")
    logger.info(f"Region: {region or 'default'}")

    try:
        manager = RESCertificateManager(domain, blue_env, green_env, region)

        logger.info("Processing wildcard certificate for web application")
        result = manager.deploy_web_certificate(blue_env, auto_validate=auto_validate)

        # Print summary for wildcard cert with color coding
        print("\n" + Colors.BOLD + "=" * 80)
        print("RES WEB APPLICATION WILDCARD CERTIFICATE DEPLOYMENT SUMMARY")
        print("=" * 80 + Colors.ENDC)
        print(
            f"\n{Colors.BOLD}Wildcard Certificate{Colors.ENDC} (covers {Colors.OKCYAN}*.{domain}{Colors.ENDC}, {Colors.OKCYAN}*.blue.{domain}{Colors.ENDC}, {Colors.OKCYAN}*.green.{domain}{Colors.ENDC}):"
        )

        if result.get("Status") == "ISSUED":
            print(f"  {Colors.OKGREEN}✓ Status: {result['Status']}{Colors.ENDC}")
            print(
                f"  ACMCertificateARNforWebApp: {Colors.OKCYAN}{result['CertificateArn']}{Colors.ENDC}"
            )

            # Print Blue environment VDI secrets
            if "BluePrivateKeySecretARNforVDI" in result:
                print(
                    f"\n  {Colors.OKBLUE}{Colors.BOLD}Blue Environment VDI Secrets:{Colors.ENDC}"
                )
                print(
                    f"    PrivateKeySecretARNforVDI: {Colors.OKCYAN}{result['BluePrivateKeySecretARNforVDI']}{Colors.ENDC}"
                )
                print(
                    f"    CertificateSecretARNforVDI: {Colors.OKCYAN}{result['BlueCertificateSecretARNforVDI']}{Colors.ENDC}"
                )

            # Print Green environment VDI secrets
            if "GreenPrivateKeySecretARNforVDI" in result:
                print(
                    f"\n  {Colors.OKGREEN}{Colors.BOLD}Green Environment VDI Secrets:{Colors.ENDC}"
                )
                print(
                    f"    PrivateKeySecretARNforVDI: {Colors.OKCYAN}{result['GreenPrivateKeySecretARNforVDI']}{Colors.ENDC}"
                )
                print(
                    f"    CertificateSecretARNforVDI: {Colors.OKCYAN}{result['GreenCertificateSecretARNforVDI']}{Colors.ENDC}"
                )
        elif result.get("Status") == "PENDING_VALIDATION":
            print(f"  {Colors.WARNING}⚠ Status: {result['Status']}{Colors.ENDC}")
            print(
                f"  Certificate ARN (ACMCertificateARNforWebApp): {Colors.OKCYAN}{result['CertificateArn']}{Colors.ENDC}"
            )
            print(
                f"  {Colors.WARNING}Action Required: Complete DNS validation{Colors.ENDC}"
            )
            if "DNSRecords" in result:
                print(
                    f"\n  {Colors.BOLD}DNS Validation Records to Create:{Colors.ENDC}"
                )
                for i, record in enumerate(result["DNSRecords"], 1):
                    print(f"    {Colors.BOLD}Record {i}:{Colors.ENDC}")
                    print(f"      Name:  {Colors.OKCYAN}{record['Name']}{Colors.ENDC}")
                    print(f"      Type:  {record['Type']}")
                    print(f"      Value: {Colors.OKCYAN}{record['Value']}{Colors.ENDC}")
        else:
            print(
                f"  {Colors.FAIL}✗ Status: {result.get('Status', 'UNKNOWN')}{Colors.ENDC}"
            )
            if "Error" in result:
                print(f"  {Colors.FAIL}Error: {result['Error']}{Colors.ENDC}")

        print(Colors.BOLD + "=" * 80 + Colors.ENDC)
        logger.info("Certificate deployment completed")
    except Exception as e:
        logger.error(f"Deployment failed: {str(e)}", exc_info=verbose)
        sys.exit(1)


@cli.command()
@click.pass_context
@click.option(
    "--domain",
    "-d",
    required=True,
    help="Base domain name (e.g., yourresdomain.com)",
)
@click.option(
    "--blue-env",
    default="res-blue",
    callback=validate_environment_name,
    help="Blue environment name (default: res-blue)",
)
@click.option(
    "--green-env",
    default="res-green",
    callback=validate_environment_name,
    help="Green environment name (default: res-green)",
)
@click.option(
    "--environment",
    "-e",
    type=click.Choice(["blue", "green", "both"], case_sensitive=False),
    default="both",
    help="Target environment for VDC certificates: blue, green, or both (default: both)",
)
@click.option(
    "--auto-validate",
    is_flag=True,
    help="Automatically create DNS validation records in Route53 (default: print records for manual setup)",
)
@click.option(
    "--region",
    help="AWS region (defaults to session region)",
)
@click.option(
    "--verbose",
    "-v",
    is_flag=True,
    help="Enable verbose logging (DEBUG level)",
)
@click.option(
    "--quiet",
    "-q",
    is_flag=True,
    help="Suppress all logging except errors",
)
def vdi(
    ctx,
    domain: str,
    blue_env: str,
    green_env: str,
    environment: str,
    auto_validate: bool,
    region: Optional[str],
    verbose: bool,
    quiet: bool,
):
    """[DEPRECATED] Create individual certificates for RES Virtual Desktop Interface.

    ⚠️  DEPRECATION WARNING ⚠️
    This command is DEPRECATED. Use 'res-blue-green cert' instead.

    The 'cert' command now creates a single wildcard certificate that serves both
    web application and VDI needs, eliminating the need for separate individual
    certificates. The wildcard certificate (*.blue.domain and *.green.domain)
    covers blue.domain and green.domain for VDI use.

    This command is kept for backward compatibility but will be removed in a future version.

    Creates individual certificates for blue.domain and green.domain,
    used for RES Virtual Desktop Interface (VDI).

    The certificates are validated via DNS. By default, the script will
    display the DNS validation records for manual creation. Use --auto-validate
    to automatically create validation records in Route53.

    Note: Private keys are stored unencrypted in Secrets Manager as
    Secrets Manager provides encryption at rest.

    Environment names must:
    - Start with 'res-'
    - NOT contain capital letters
    - Not be longer than 11 characters

    Examples:

        # RECOMMENDED: Use the cert command instead
        res-blue-green cert --domain yourdomain.com --auto-validate

        # Deploy VDI certificates for both blue and green environments (DEPRECATED)
        python certificate_manager.py vdi --domain yourdomain.com

        # Deploy VDI certificate for only blue environment (DEPRECATED)
        python certificate_manager.py vdi --domain yourdomain.com -e blue

        # Deploy with auto-validation (DEPRECATED)
        python certificate_manager.py vdi --domain yourdomain.com --auto-validate

        # Deploy with custom environment names (DEPRECATED)
        python certificate_manager.py vdi --domain yourdomain.com --blue-env res-prod --green-env res-stg
    """
    # Adjust logging level based on flags
    if quiet:
        logging.getLogger().setLevel(logging.ERROR)
    elif verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # Print deprecation warning
    print("\n" + Colors.WARNING + Colors.BOLD + "=" * 80)
    print("⚠️  DEPRECATION WARNING ⚠️")
    print("=" * 80 + Colors.ENDC)
    print(
        Colors.WARNING
        + "The 'vdi' command is DEPRECATED and will be removed in a future version."
    )
    print("Please use 'res-blue-green cert' instead, which creates a single wildcard")
    print("certificate that serves both web application and VDI needs.")
    print("\nRecommended command:")
    print(f"  res-blue-green cert --domain {domain} --auto-validate")
    print("=" * 80 + Colors.ENDC + "\n")

    logger.warning("Using DEPRECATED 'vdi' command. Please migrate to 'web' command.")
    logger.info("Starting RES VDI Certificate Deployment with ACM")
    logger.info(f"Domain: {domain}")
    logger.info(f"Blue Environment: {blue_env}")
    logger.info(f"Green Environment: {green_env}")
    logger.info(f"Target Environment: {environment}")
    logger.info(f"Auto-validate: {auto_validate}")
    logger.info(f"Region: {region or 'default'}")

    try:
        manager = RESCertificateManager(domain, blue_env, green_env, region)

        logger.info(f"Processing VDI certificates for {environment} environment(s)")
        manager.deploy_vdi_certificate(environment.lower(), auto_validate=auto_validate)

        logger.info("Certificate deployment completed")
    except Exception as e:
        logger.error(f"Deployment failed: {str(e)}", exc_info=verbose)
        sys.exit(1)


@cli.command()
@click.pass_context
@click.option(
    "--domain",
    "-d",
    required=True,
    help="Base domain name (e.g., yourresdomain.com)",
)
@click.option(
    "--blue-env",
    default="res-blue",
    callback=validate_environment_name,
    help="Blue environment name (default: res-blue)",
)
@click.option(
    "--green-env",
    default="res-green",
    callback=validate_environment_name,
    help="Green environment name (default: res-green)",
)
@click.option(
    "--environment",
    "-e",
    type=click.Choice(["blue", "green", "both"], case_sensitive=False),
    default="both",
    help="Update secrets for specific environment: blue, green, or both (default: both)",
)
@click.option(
    "--region",
    help="AWS region (defaults to session region)",
)
@click.option(
    "--verbose",
    "-v",
    is_flag=True,
    help="Enable verbose logging (DEBUG level)",
)
@click.option(
    "--quiet",
    "-q",
    is_flag=True,
    help="Suppress all logging except errors",
)
def update_secrets(
    ctx,
    domain: str,
    blue_env: str,
    green_env: str,
    environment: str,
    region: Optional[str],
    verbose: bool,
    quiet: bool,
):
    """Update Secrets Manager with current certificate data from ACM.

    This command is used after ACM has automatically renewed your VDI certificates
    to sync the renewed certificate data to Secrets Manager. ACM automatically
    renews certificates, but the exported certificate data in Secrets Manager
    needs to be manually updated.

    Run this command:
    - After receiving an ACM renewal notification
    - Periodically (e.g., monthly) to ensure Secrets Manager is up-to-date
    - When you notice certificate expiration warnings in RES

    Examples:

        # Update secrets for both blue and green environments
        python certificate_manager.py update-secrets --domain yourdomain.com

        # Update only blue environment
        python certificate_manager.py update-secrets --domain yourdomain.com -e blue

        # Update with custom environment names
        python certificate_manager.py update-secrets --domain yourdomain.com --blue-env res-prod --green-env res-stg
    """
    # Adjust logging level based on flags
    if quiet:
        logging.getLogger().setLevel(logging.ERROR)
    elif verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    logger.info("Starting Secrets Manager Update from ACM Certificates")
    logger.info(f"Domain: {domain}")
    logger.info(f"Blue Environment: {blue_env}")
    logger.info(f"Green Environment: {green_env}")
    logger.info(f"Target Environment: {environment}")
    logger.info(f"Region: {region or 'default'}")

    try:
        manager = RESCertificateManager(domain, blue_env, green_env, region)

        env_mapping = {
            "blue": blue_env,
            "green": green_env,
        }

        # Determine which environments to update
        if environment == "both":
            environments_to_update = ["blue", "green"]
        else:
            environments_to_update = [environment]

        results = {}

        for env in environments_to_update:
            env_name = env_mapping[env]

            # Extract environment color from env_name
            if env_name.startswith("res-"):
                env_color = env_name.split("-", 1)[1]
            else:
                env_color = env_name

            fqdn = f"{env_color}.{domain}"

            logger.info("=" * 80)
            logger.info(f"Updating secrets for {env_color.upper()} environment")
            logger.info(f"FQDN: {fqdn}")
            logger.info(f"RES Environment Name: {env_name}")
            logger.info("=" * 80)

            try:
                # Step 1: Find existing certificate
                logger.info(f"Looking for existing certificate for {fqdn}")
                cert_arn = manager._find_existing_certificate(fqdn)

                if not cert_arn:
                    logger.error(f"No certificate found for {fqdn}")
                    results[env] = {
                        "Status": "FAILED",
                        "Error": f"No certificate found for {fqdn}",
                    }
                    continue

                logger.info(f"Found certificate: {cert_arn}")

                # Step 2: Check certificate status
                cert_details = manager.acm_client.describe_certificate(
                    CertificateArn=cert_arn
                )
                cert_status = cert_details["Certificate"]["Status"]
                logger.info(f"Certificate status: {cert_status}")

                if cert_status != "ISSUED":
                    logger.warning(
                        f"Certificate is not ISSUED (status: {cert_status}), skipping"
                    )
                    results[env] = {
                        "Status": "SKIPPED",
                        "CertificateArn": cert_arn,
                        "Reason": f"Certificate status is {cert_status}",
                    }
                    continue

                # Step 3: Export certificate from ACM
                logger.info("Exporting certificate from ACM")
                cert_data = manager._export_certificate(cert_arn)

                # Step 4: Store in Secrets Manager with VDI tags
                logger.info("Updating Secrets Manager")
                vdi_tags = [
                    {"Key": "res:EnvironmentName", "Value": env_name},
                    {"Key": "res:ModuleName", "Value": "virtual-desktop-controller"},
                ]
                secret_arns = manager._store_secrets(
                    cert_data, cert_arn, env_name, vdi_tags
                )

                results[env] = {
                    "Status": "UPDATED",
                    "CertificateArn": cert_arn,
                    "PrivateKeySecretArn": secret_arns["PrivateKeySecretARNforVDI"],
                    "CertificateSecretArn": secret_arns["CertificateSecretARNforVDI"],
                }

                logger.info(f"{env_color.upper()} Environment Results:")
                logger.info(f"  Certificate ARN: {cert_arn}")
                logger.info(
                    f"  Private Key Secret ARN: {secret_arns['PrivateKeySecretARNforVDI']}"
                )
                logger.info(
                    f"  Certificate Secret ARN: {secret_arns['CertificateSecretARNforVDI']}"
                )

            except Exception as e:
                logger.error(f"Failed to update {env} environment: {str(e)}")
                results[env] = {"Status": "FAILED", "Error": str(e)}

        # Print summary
        _print_update_summary(results)

        logger.info("Secrets update completed")
    except Exception as e:
        logger.error(f"Update failed: {str(e)}", exc_info=verbose)
        sys.exit(1)


def _print_update_summary(results: Dict[str, Dict[str, str]]):
    """Print summary for secrets update operation"""
    print("\n" + Colors.BOLD + "=" * 80)
    print("SECRETS MANAGER UPDATE SUMMARY")
    print("=" * 80 + Colors.ENDC)

    for environment in ["blue", "green"]:
        if environment in results:
            env_color = Colors.OKBLUE if environment == "blue" else Colors.OKGREEN
            print(
                f"\n{env_color}{Colors.BOLD}{environment.upper()} Environment:{Colors.ENDC}"
            )
            result = results[environment]

            if result.get("Status") == "UPDATED":
                print(f"  {Colors.OKGREEN}✓ Status: {result['Status']}{Colors.ENDC}")
                print(
                    f"  Certificate ARN: {Colors.OKCYAN}{result['CertificateArn']}{Colors.ENDC}"
                )
                print(
                    f"  PrivateKeySecretArn: {Colors.OKCYAN}{result['PrivateKeySecretArn']}{Colors.ENDC}"
                )
                print(
                    f"  CertificateSecretArn: {Colors.OKCYAN}{result['CertificateSecretArn']}{Colors.ENDC}"
                )
            elif result.get("Status") == "SKIPPED":
                print(f"  {Colors.WARNING}⊘ Status: {result['Status']}{Colors.ENDC}")
                print(
                    f"  Certificate ARN: {Colors.OKCYAN}{result['CertificateArn']}{Colors.ENDC}"
                )
                print(f"  Reason: {result.get('Reason', 'Unknown')}")
            else:
                print(
                    f"  {Colors.FAIL}✗ Status: {result.get('Status', 'UNKNOWN')}{Colors.ENDC}"
                )
                if "Error" in result:
                    print(f"  {Colors.FAIL}Error: {result['Error']}{Colors.ENDC}")

    print(Colors.BOLD + "=" * 80 + Colors.ENDC)
