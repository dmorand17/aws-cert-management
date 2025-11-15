#!/usr/bin/env python3
"""
Automatic Certificate Renewal Manager

Sets up EventBridge and Lambda automation to automatically update Secrets Manager
when ACM certificates are renewed. This ensures VDI certificates in Secrets Manager
stay synchronized with ACM's automatic renewal process.
"""

import json
import logging
import sys
import zipfile
from io import BytesIO
from typing import Dict, Optional

import boto3
import click


# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)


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


# Lambda function code
LAMBDA_CODE = '''
import json
import os
import secrets
import string
import boto3
from botocore.exceptions import ClientError
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization

# Environment variables
DOMAIN_NAME = os.environ['DOMAIN_NAME']
BLUE_ENV_NAME = os.environ['BLUE_ENV_NAME']
GREEN_ENV_NAME = os.environ['GREEN_ENV_NAME']
SNS_TOPIC_ARN = os.environ.get('SNS_TOPIC_ARN', '')

# AWS clients
acm_client = boto3.client('acm')
secrets_client = boto3.client('secretsmanager')
sns_client = boto3.client('sns') if SNS_TOPIC_ARN else None


def send_failure_notification(message):
    """Send failure notification to SNS"""
    if sns_client and SNS_TOPIC_ARN:
        try:
            sns_client.publish(
                TopicArn=SNS_TOPIC_ARN,
                Subject='RES Certificate Renewal Update Failed',
                Message=message
            )
        except Exception as e:
            print(f"Failed to send SNS notification: {str(e)}")


def generate_temporary_passphrase(length=32):
    """Generate a secure temporary passphrase"""
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def decrypt_private_key(encrypted_key_bytes, passphrase):
    """Decrypt a PEM-encrypted private key"""
    try:
        private_key = serialization.load_pem_private_key(
            encrypted_key_bytes,
            password=passphrase.encode(),
            backend=default_backend()
        )

        # Serialize to unencrypted PEM
        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        )

        return pem.decode()
    except Exception as e:
        print(f"Error decrypting private key: {str(e)}")
        raise


def export_certificate(cert_arn):
    """Export certificate from ACM"""
    print(f"Exporting certificate: {cert_arn}")

    passphrase = generate_temporary_passphrase()

    try:
        response = acm_client.export_certificate(
            CertificateArn=cert_arn,
            Passphrase=passphrase.encode()
        )

        # Decrypt the private key
        decrypted_key = decrypt_private_key(
            response['PrivateKey'].encode(),
            passphrase
        )

        return {
            'Certificate': response['Certificate'],
            'CertificateChain': response['CertificateChain'],
            'PrivateKey': decrypted_key
        }
    except Exception as e:
        print(f"Failed to export certificate: {str(e)}")
        raise


def update_secret(secret_name, secret_value, description, tags):
    """Update or create a secret in Secrets Manager"""
    try:
        # Try to create the secret
        response = secrets_client.create_secret(
            Name=secret_name,
            Description=description,
            SecretString=secret_value,
            Tags=tags
        )
        print(f"Created secret: {response['ARN']}")
        return response['ARN']
    except secrets_client.exceptions.ResourceExistsException:
        # Secret exists, update it
        print(f"Secret {secret_name} exists, updating...")
        secrets_client.put_secret_value(
            SecretId=secret_name,
            SecretString=secret_value
        )
        describe_response = secrets_client.describe_secret(SecretId=secret_name)
        print(f"Updated secret: {describe_response['ARN']}")
        return describe_response['ARN']


def get_certificate_domain(cert_arn):
    """Get domain name from certificate"""
    try:
        response = acm_client.describe_certificate(CertificateArn=cert_arn)
        return response['Certificate']['DomainName']
    except Exception as e:
        print(f"Failed to get certificate domain: {str(e)}")
        raise


def determine_environment(domain):
    """Determine which environment based on certificate domain"""
    if domain.startswith('blue.'):
        return 'blue', BLUE_ENV_NAME
    elif domain.startswith('green.'):
        return 'green', GREEN_ENV_NAME
    else:
        return None, None


def update_secrets_for_certificate(cert_arn, env_name):
    """Update Secrets Manager with certificate data"""
    print(f"Processing certificate: {cert_arn}")
    print(f"Environment: {env_name}")

    # Export certificate
    cert_data = export_certificate(cert_arn)

    # Prepare tags
    tags = [
        {'Key': 'res:EnvironmentName', 'Value': env_name},
        {'Key': 'res:ModuleName', 'Value': 'virtual-desktop-controller'},
        {'Key': 'ManagedBy', 'Value': 'ACM-Auto-Renewal-Updater'}
    ]

    # Update private key secret
    private_key_name = f"{env_name}-vdi-private-key"
    private_key_arn = update_secret(
        private_key_name,
        cert_data['PrivateKey'],
        f"VDI private key for {env_name} environment",
        tags
    )

    # Update certificate secret
    full_certificate = cert_data['Certificate'] + '\\n' + cert_data['CertificateChain']
    certificate_name = f"{env_name}-vdi-certificate"
    certificate_arn = update_secret(
        certificate_name,
        full_certificate,
        f"VDI certificate for {env_name} environment",
        tags
    )

    return {
        'PrivateKeySecretArn': private_key_arn,
        'CertificateSecretArn': certificate_arn
    }


def lambda_handler(event, context):
    """
    Lambda handler triggered by ACM certificate events

    Event structure from ACM:
    {
      "version": "0",
      "id": "event-id",
      "detail-type": "ACM Certificate Approaching Expiration",
      "source": "aws.acm",
      "account": "123456789012",
      "time": "2024-01-15T12:00:00Z",
      "region": "us-east-1",
      "resources": [
        "arn:aws:acm:us-east-1:123456789012:certificate/abc-123"
      ],
      "detail": {
        "DaysToExpiry": 45,
        "CommonName": "blue.example.com"
      }
    }
    """
    print(f"Received event: {json.dumps(event)}")

    try:
        # Extract certificate ARN from event
        cert_arn = event['resources'][0] if event.get('resources') else None

        if not cert_arn:
            print("No certificate ARN in event, checking all VDI certificates")
            # Fallback: update all known certificates
            return update_all_certificates()

        # Get certificate domain
        cert_domain = get_certificate_domain(cert_arn)
        print(f"Certificate domain: {cert_domain}")

        # Check if this is a VDI certificate we care about
        env_color, env_name = determine_environment(cert_domain)

        if not env_name:
            print(f"Certificate {cert_domain} is not a VDI certificate, skipping")
            return {
                'statusCode': 200,
                'body': json.dumps({'message': f'Certificate {cert_domain} not managed'})
            }

        # Verify domain matches
        expected_domain = f"{env_color}.{DOMAIN_NAME}"
        if cert_domain != expected_domain:
            print(f"Domain mismatch: expected {expected_domain}, got {cert_domain}")
            return {
                'statusCode': 200,
                'body': json.dumps({'message': 'Domain mismatch'})
            }

        # Check certificate status
        cert_response = acm_client.describe_certificate(CertificateArn=cert_arn)
        cert_status = cert_response['Certificate']['Status']

        if cert_status != 'ISSUED':
            print(f"Certificate status is {cert_status}, not ISSUED. Skipping.")
            return {
                'statusCode': 200,
                'body': json.dumps({'message': f'Certificate not ISSUED (status: {cert_status})'})
            }

        # Update Secrets Manager
        print(f"Updating secrets for {env_name} environment")
        result = update_secrets_for_certificate(cert_arn, env_name)

        print(f"Successfully updated secrets:")
        print(f"  Private Key: {result['PrivateKeySecretArn']}")
        print(f"  Certificate: {result['CertificateSecretArn']}")

        return {
            'statusCode': 200,
            'body': json.dumps({
                'message': 'Secrets updated successfully',
                'environment': env_name,
                'certificateArn': cert_arn,
                'secretArns': result
            })
        }

    except Exception as e:
        error_message = f"Failed to update secrets: {str(e)}"
        print(error_message)

        # Send failure notification
        if SNS_TOPIC_ARN:
            detailed_message = f"""
Certificate Renewal Update Failed

Error: {str(e)}

Certificate ARN: {event.get('resources', ['N/A'])[0]}
Domain: {DOMAIN_NAME}

Please manually update the secrets using:
res-blue-green update-secrets --domain {DOMAIN_NAME}

Check Lambda logs for details.
            """
            send_failure_notification(detailed_message)

        raise


def update_all_certificates():
    """Update all VDI certificates (used for scheduled checks)"""
    results = []

    for env_color, env_name in [('blue', BLUE_ENV_NAME), ('green', GREEN_ENV_NAME)]:
        fqdn = f"{env_color}.{DOMAIN_NAME}"
        print(f"Checking certificate for {fqdn}")

        try:
            # Find certificate by domain
            paginator = acm_client.get_paginator('list_certificates')
            for page in paginator.paginate(CertificateStatuses=['ISSUED']):
                for cert in page['CertificateSummaryList']:
                    if cert['DomainName'] == fqdn:
                        cert_arn = cert['CertificateArn']
                        print(f"Found certificate: {cert_arn}")
                        result = update_secrets_for_certificate(cert_arn, env_name)
                        results.append({'environment': env_name, 'status': 'updated', 'result': result})
                        break
        except Exception as e:
            print(f"Failed to update {env_name}: {str(e)}")
            results.append({'environment': env_name, 'status': 'failed', 'error': str(e)})

    return {
        'statusCode': 200,
        'body': json.dumps({'message': 'Bulk update completed', 'results': results})
    }
'''


class AutoRenewalManager:
    """Manages EventBridge and Lambda setup for automatic certificate renewal"""

    def __init__(
        self,
        domain: str,
        blue_env: str = "res-blue",
        green_env: str = "res-green",
        region: Optional[str] = None,
    ):
        """
        Initialize Auto Renewal Manager

        Args:
            domain: Base domain name
            blue_env: Blue environment name
            green_env: Green environment name
            region: AWS region (defaults to session region)
        """
        self.domain = domain
        self.blue_env = blue_env
        self.green_env = green_env
        self.region = region or boto3.Session().region_name

        self.lambda_client = boto3.client("lambda", region_name=self.region)
        self.events_client = boto3.client("events", region_name=self.region)
        self.iam_client = boto3.client("iam")
        self.logs_client = boto3.client("logs", region_name=self.region)
        self.sns_client = boto3.client("sns", region_name=self.region)

        self.function_name = (
            f"res-certificate-renewal-updater-{self.domain.replace('.', '-')}"
        )
        self.role_name = f"res-cert-renewal-role-{self.domain.replace('.', '-')}"
        self.rule_name = f"res-cert-renewal-rule-{self.domain.replace('.', '-')}"

    def _create_lambda_deployment_package(self) -> bytes:
        """Create Lambda deployment package as ZIP"""
        logger.info("Creating Lambda deployment package")

        zip_buffer = BytesIO()
        with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as zip_file:
            zip_file.writestr("lambda_function.py", LAMBDA_CODE)

        return zip_buffer.getvalue()

    def _create_iam_role(self) -> str:
        """Create IAM role for Lambda function"""
        logger.info(f"Creating IAM role: {self.role_name}")

        assume_role_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }
            ],
        }

        try:
            response = self.iam_client.create_role(
                RoleName=self.role_name,
                AssumeRolePolicyDocument=json.dumps(assume_role_policy),
                Description=f"Role for RES certificate renewal updater - {self.domain}",
                Tags=[
                    {"Key": "Domain", "Value": self.domain},
                    {"Key": "Purpose", "Value": "CertificateRenewalAutomation"},
                ],
            )
            role_arn = response["Role"]["Arn"]
            logger.info(f"Created role: {role_arn}")

        except self.iam_client.exceptions.EntityAlreadyExistsException:
            logger.info(f"Role {self.role_name} already exists")
            response = self.iam_client.get_role(RoleName=self.role_name)
            role_arn = response["Role"]["Arn"]

        # Attach policies
        self._attach_role_policies()

        return role_arn

    def _attach_role_policies(self):
        """Attach necessary policies to the Lambda role"""
        logger.info("Attaching policies to Lambda role")

        # Attach AWS managed policy for Lambda execution
        try:
            self.iam_client.attach_role_policy(
                RoleName=self.role_name,
                PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
            )
        except self.iam_client.exceptions.PolicyNotAttachableException:
            pass  # Already attached

        # Create inline policy for ACM and Secrets Manager
        policy_document = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": [
                        "acm:DescribeCertificate",
                        "acm:ListCertificates",
                        "acm:ExportCertificate",
                        "acm:GetCertificate",
                        "acm:ListTagsForCertificate",
                    ],
                    "Resource": "*",
                },
                {
                    "Effect": "Allow",
                    "Action": [
                        "secretsmanager:CreateSecret",
                        "secretsmanager:UpdateSecret",
                        "secretsmanager:PutSecretValue",
                        "secretsmanager:DescribeSecret",
                        "secretsmanager:TagResource",
                    ],
                    "Resource": [
                        f"arn:aws:secretsmanager:{self.region}:*:secret:{self.blue_env}-vdi-*",
                        f"arn:aws:secretsmanager:{self.region}:*:secret:{self.green_env}-vdi-*",
                    ],
                },
            ],
        }

        try:
            self.iam_client.put_role_policy(
                RoleName=self.role_name,
                PolicyName="CertificateManagementPolicy",
                PolicyDocument=json.dumps(policy_document),
            )
            logger.info("Attached certificate management policy")
        except Exception as e:
            logger.warning(f"Failed to attach policy: {str(e)}")

    def _create_lambda_function(self, role_arn: str) -> str:
        """Create Lambda function"""
        logger.info(f"Creating Lambda function: {self.function_name}")

        deployment_package = self._create_lambda_deployment_package()

        environment_vars = {
            "DOMAIN_NAME": self.domain,
            "BLUE_ENV_NAME": self.blue_env,
            "GREEN_ENV_NAME": self.green_env,
            "SNS_TOPIC_ARN": "",  # Can be set later if notifications are needed
        }

        try:
            response = self.lambda_client.create_function(
                FunctionName=self.function_name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="lambda_function.lambda_handler",
                Code={"ZipFile": deployment_package},
                Description=f"Auto-updates Secrets Manager when ACM renews certificates for {self.domain}",
                Timeout=300,
                MemorySize=512,
                Environment={"Variables": environment_vars},
                Tags={
                    "Domain": self.domain,
                    "Purpose": "CertificateRenewalAutomation",
                },
            )
            function_arn = response["FunctionArn"]
            logger.info(f"Created Lambda function: {function_arn}")
            return function_arn

        except self.lambda_client.exceptions.ResourceConflictException:
            logger.info(
                f"Lambda function {self.function_name} already exists, updating"
            )
            response = self.lambda_client.update_function_code(
                FunctionName=self.function_name, ZipFile=deployment_package
            )
            self.lambda_client.update_function_configuration(
                FunctionName=self.function_name,
                Environment={"Variables": environment_vars},
            )
            function_arn = response["FunctionArn"]
            logger.info(f"Updated Lambda function: {function_arn}")
            return function_arn

    def _create_log_group(self):
        """Create CloudWatch Log Group for Lambda"""
        log_group_name = f"/aws/lambda/{self.function_name}"

        try:
            self.logs_client.create_log_group(logGroupName=log_group_name)
            logger.info(f"Created log group: {log_group_name}")

            # Set retention to 30 days
            self.logs_client.put_retention_policy(
                logGroupName=log_group_name, retentionInDays=30
            )
        except self.logs_client.exceptions.ResourceAlreadyExistsException:
            logger.debug(f"Log group {log_group_name} already exists")

    def _create_eventbridge_rule(self, function_arn: str) -> str:
        """Create EventBridge rule for ACM events"""
        logger.info(f"Creating EventBridge rule: {self.rule_name}")

        event_pattern = {
            "source": ["aws.acm"],
            "detail-type": ["ACM Certificate Approaching Expiration"],
            "detail": {"DaysToExpiry": [{"numeric": ["<=", 45]}]},
        }

        try:
            response = self.events_client.put_rule(
                Name=self.rule_name,
                Description=f"Trigger certificate renewal updater for {self.domain}",
                EventPattern=json.dumps(event_pattern),
                State="ENABLED",
                Tags=[
                    {"Key": "Domain", "Value": self.domain},
                    {"Key": "Purpose", "Value": "CertificateRenewalAutomation"},
                ],
            )
            rule_arn = response["RuleArn"]
            logger.info(f"Created EventBridge rule: {rule_arn}")

        except Exception as e:
            logger.error(f"Failed to create rule: {str(e)}")
            raise

        # Add Lambda as target
        self.events_client.put_targets(
            Rule=self.rule_name,
            Targets=[
                {
                    "Id": "1",
                    "Arn": function_arn,
                }
            ],
        )
        logger.info("Added Lambda as EventBridge target")

        # Grant EventBridge permission to invoke Lambda
        try:
            self.lambda_client.add_permission(
                FunctionName=self.function_name,
                StatementId=f"AllowEventBridge-{self.rule_name}",
                Action="lambda:InvokeFunction",
                Principal="events.amazonaws.com",
                SourceArn=rule_arn,
            )
            logger.info("Granted EventBridge permission to invoke Lambda")
        except self.lambda_client.exceptions.ResourceConflictException:
            logger.debug("Permission already exists")

        return rule_arn

    def setup(self, notification_email: Optional[str] = None) -> Dict[str, str]:
        """
        Set up complete automation stack

        Args:
            notification_email: Optional email for failure notifications

        Returns:
            Dictionary with ARNs of created resources
        """
        logger.info("=" * 80)
        logger.info("Setting up ACM Certificate Auto-Renewal Automation")
        logger.info(f"Domain: {self.domain}")
        logger.info(f"Blue Environment: {self.blue_env}")
        logger.info(f"Green Environment: {self.green_env}")
        logger.info(f"Region: {self.region}")
        logger.info("=" * 80)

        results = {}

        try:
            # Step 1: Create IAM role
            role_arn = self._create_iam_role()
            results["RoleArn"] = role_arn

            # Wait for role to propagate
            import time

            logger.info("Waiting for IAM role to propagate...")
            time.sleep(10)

            # Step 2: Create Lambda function
            function_arn = self._create_lambda_function(role_arn)
            results["FunctionArn"] = function_arn

            # Step 3: Create log group
            self._create_log_group()

            # Step 4: Create EventBridge rule
            rule_arn = self._create_eventbridge_rule(function_arn)
            results["RuleArn"] = rule_arn

            # Step 5: Setup SNS if email provided
            if notification_email:
                topic_arn = self._create_sns_topic(notification_email)
                results["SNSTopicArn"] = topic_arn

                # Update Lambda environment variable
                self.lambda_client.update_function_configuration(
                    FunctionName=self.function_name,
                    Environment={
                        "Variables": {
                            "DOMAIN_NAME": self.domain,
                            "BLUE_ENV_NAME": self.blue_env,
                            "GREEN_ENV_NAME": self.green_env,
                            "SNS_TOPIC_ARN": topic_arn,
                        }
                    },
                )

            logger.info("✓ Automation setup completed successfully")
            return results

        except Exception as e:
            logger.error(f"Setup failed: {str(e)}")
            raise

    def _create_sns_topic(self, email: str) -> str:
        """Create SNS topic for notifications"""
        topic_name = f"res-cert-renewal-failures-{self.domain.replace('.', '-')}"

        try:
            response = self.sns_client.create_topic(
                Name=topic_name,
                Tags=[
                    {"Key": "Domain", "Value": self.domain},
                    {"Key": "Purpose", "Value": "CertificateRenewalNotifications"},
                ],
            )
            topic_arn = response["TopicArn"]
            logger.info(f"Created SNS topic: {topic_arn}")

            # Subscribe email
            self.sns_client.subscribe(
                TopicArn=topic_arn, Protocol="email", Endpoint=email
            )
            logger.info(
                f"Subscribed {email} to SNS topic (check email for confirmation)"
            )

            # Add policy to allow Lambda to publish
            policy = {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "SNS:Publish",
                        "Resource": topic_arn,
                    }
                ],
            }
            self.sns_client.set_topic_attributes(
                TopicArn=topic_arn,
                AttributeName="Policy",
                AttributeValue=json.dumps(policy),
            )

            return topic_arn

        except self.sns_client.exceptions.TopicLimitExceededException:
            logger.warning("SNS topic limit exceeded, skipping notification setup")
            return ""

    def teardown(self):
        """Remove all automation resources"""
        logger.info("Tearing down ACM Certificate Auto-Renewal Automation")

        try:
            # Remove EventBridge targets and rule
            try:
                self.events_client.remove_targets(Rule=self.rule_name, Ids=["1"])
                logger.info("Removed EventBridge targets")
            except self.events_client.exceptions.ResourceNotFoundException:
                pass

            try:
                self.events_client.delete_rule(Name=self.rule_name)
                logger.info("Deleted EventBridge rule")
            except self.events_client.exceptions.ResourceNotFoundException:
                pass

            # Delete Lambda function
            try:
                self.lambda_client.delete_function(FunctionName=self.function_name)
                logger.info("Deleted Lambda function")
            except self.lambda_client.exceptions.ResourceNotFoundException:
                pass

            # Delete log group
            try:
                self.logs_client.delete_log_group(
                    logGroupName=f"/aws/lambda/{self.function_name}"
                )
                logger.info("Deleted log group")
            except self.logs_client.exceptions.ResourceNotFoundException:
                pass

            # Delete IAM role policies and role
            try:
                # Remove inline policies
                policies = self.iam_client.list_role_policies(RoleName=self.role_name)
                for policy_name in policies["PolicyNames"]:
                    self.iam_client.delete_role_policy(
                        RoleName=self.role_name, PolicyName=policy_name
                    )

                # Detach managed policies
                attached = self.iam_client.list_attached_role_policies(
                    RoleName=self.role_name
                )
                for policy in attached["AttachedPolicies"]:
                    self.iam_client.detach_role_policy(
                        RoleName=self.role_name, PolicyArn=policy["PolicyArn"]
                    )

                # Delete role
                self.iam_client.delete_role(RoleName=self.role_name)
                logger.info("Deleted IAM role")
            except self.iam_client.exceptions.NoSuchEntityException:
                pass

            logger.info("✓ Teardown completed successfully")

        except Exception as e:
            logger.error(f"Teardown failed: {str(e)}")
            raise

    def status(self) -> Dict[str, str]:
        """Check status of automation components"""
        logger.info("Checking automation status")

        status = {}

        # Check Lambda function
        try:
            response = self.lambda_client.get_function(FunctionName=self.function_name)
            status["Lambda"] = "EXISTS"
            status["LambdaArn"] = response["Configuration"]["FunctionArn"]
            status["LambdaState"] = response["Configuration"]["State"]
        except self.lambda_client.exceptions.ResourceNotFoundException:
            status["Lambda"] = "NOT_FOUND"

        # Check EventBridge rule
        try:
            response = self.events_client.describe_rule(Name=self.rule_name)
            status["EventBridgeRule"] = "EXISTS"
            status["RuleState"] = response["State"]
            status["RuleArn"] = response["Arn"]
        except self.events_client.exceptions.ResourceNotFoundException:
            status["EventBridgeRule"] = "NOT_FOUND"

        # Check IAM role
        try:
            response = self.iam_client.get_role(RoleName=self.role_name)
            status["IAMRole"] = "EXISTS"
            status["RoleArn"] = response["Role"]["Arn"]
        except self.iam_client.exceptions.NoSuchEntityException:
            status["IAMRole"] = "NOT_FOUND"

        return status

    def test_function(self) -> Dict:
        """Test Lambda function with sample event"""
        logger.info("Testing Lambda function")

        test_event = {
            "source": "manual-test",
            "detail-type": "Manual Test",
            "resources": [],
            "detail": {"CommonName": f"blue.{self.domain}"},
        }

        try:
            response = self.lambda_client.invoke(
                FunctionName=self.function_name,
                InvocationType="RequestResponse",
                Payload=json.dumps(test_event),
            )

            result = json.loads(response["Payload"].read())
            logger.info(f"Test result: {result}")
            return result

        except Exception as e:
            logger.error(f"Test failed: {str(e)}")
            raise


@click.group()
def cli():
    """Manage automatic certificate renewal automation"""
    pass


@click.command()
@click.option("--domain", "-d", required=True, help="Base domain name")
@click.option("--blue-env", default="res-blue", help="Blue environment name")
@click.option("--green-env", default="res-green", help="Green environment name")
@click.option("--region", help="AWS region (defaults to session region)")
@click.option(
    "--notification-email", help="Email address for failure notifications (optional)"
)
@click.option("--verbose", "-v", is_flag=True, help="Enable verbose logging")
def setup(
    domain: str,
    blue_env: str,
    green_env: str,
    region: Optional[str],
    notification_email: Optional[str],
    verbose: bool,
):
    """Set up automatic certificate renewal automation with EventBridge and Lambda

    This creates:
    - Lambda function that updates Secrets Manager with renewed certificates
    - EventBridge rule that triggers on ACM certificate expiration warnings
    - IAM role with necessary permissions
    - CloudWatch log group for monitoring
    - (Optional) SNS topic for failure notifications

    Examples:

        # Basic setup
        python auto_renewal.py setup --domain example.com

        # With email notifications
        python auto_renewal.py setup --domain example.com --notification-email admin@example.com

        # Custom environment names
        python auto_renewal.py setup --domain example.com --blue-env res-prod --green-env res-stage
    """
    if verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    try:
        manager = AutoRenewalManager(domain, blue_env, green_env, region)
        results = manager.setup(notification_email)

        print("\n" + Colors.BOLD + "=" * 80)
        print("AUTOMATIC RENEWAL SETUP COMPLETE")
        print("=" * 80 + Colors.ENDC)

        print(f"\n{Colors.OKGREEN}✓ Automation successfully configured{Colors.ENDC}")
        print(f"\n{Colors.BOLD}Created Resources:{Colors.ENDC}")
        print(
            f"  Lambda Function: {Colors.OKCYAN}{results['FunctionArn']}{Colors.ENDC}"
        )
        print(f"  EventBridge Rule: {Colors.OKCYAN}{results['RuleArn']}{Colors.ENDC}")
        print(f"  IAM Role: {Colors.OKCYAN}{results['RoleArn']}{Colors.ENDC}")

        if "SNSTopicArn" in results:
            print(f"  SNS Topic: {Colors.OKCYAN}{results['SNSTopicArn']}{Colors.ENDC}")
            print(
                f"\n{Colors.WARNING}⚠ Check your email to confirm SNS subscription{Colors.ENDC}"
            )

        print(f"\n{Colors.BOLD}What This Does:{Colors.ENDC}")
        print("  • Monitors ACM certificates for renewal (45 days before expiration)")
        print("  • Automatically exports renewed certificates from ACM")
        print("  • Updates Secrets Manager with new certificate data")
        print(f"  • Manages certificates for: {Colors.OKCYAN}{domain}{Colors.ENDC}")

        print(f"\n{Colors.BOLD}Monitoring:{Colors.ENDC}")
        print(
            f"  CloudWatch Logs: {Colors.OKCYAN}/aws/lambda/{manager.function_name}{Colors.ENDC}"
        )

        print(Colors.BOLD + "\n" + "=" * 80 + Colors.ENDC)

    except Exception as e:
        logger.error(f"Setup failed: {str(e)}")
        sys.exit(1)


@click.command()
@click.option("--domain", "-d", required=True, help="Base domain name")
@click.option("--blue-env", default="res-blue", help="Blue environment name")
@click.option("--green-env", default="res-green", help="Green environment name")
@click.option("--region", help="AWS region (defaults to session region)")
@click.option("--verbose", "-v", is_flag=True, help="Enable verbose logging")
def teardown(
    domain: str, blue_env: str, green_env: str, region: Optional[str], verbose: bool
):
    """Remove automatic certificate renewal automation

    This deletes:
    - Lambda function
    - EventBridge rule
    - IAM role
    - CloudWatch log group

    Note: This does NOT delete the certificates or secrets, only the automation.
    """
    if verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    try:
        manager = AutoRenewalManager(domain, blue_env, green_env, region)
        manager.teardown()

        print(f"\n{Colors.OKGREEN}✓ Automation removed successfully{Colors.ENDC}")

    except Exception as e:
        logger.error(f"Teardown failed: {str(e)}")
        sys.exit(1)


@click.command()
@click.option("--domain", "-d", required=True, help="Base domain name")
@click.option("--blue-env", default="res-blue", help="Blue environment name")
@click.option("--green-env", default="res-green", help="Green environment name")
@click.option("--region", help="AWS region (defaults to session region)")
def status(domain: str, blue_env: str, green_env: str, region: Optional[str]):
    """Check status of automatic certificate renewal automation"""
    try:
        manager = AutoRenewalManager(domain, blue_env, green_env, region)
        status_info = manager.status()

        print("\n" + Colors.BOLD + "=" * 80)
        print("AUTOMATION STATUS")
        print("=" * 80 + Colors.ENDC)

        for component, state in status_info.items():
            if component.endswith("Arn") or component.endswith("State"):
                continue

            if state == "EXISTS":
                print(f"\n{Colors.OKGREEN}✓ {component}: {state}{Colors.ENDC}")
            else:
                print(f"\n{Colors.FAIL}✗ {component}: {state}{Colors.ENDC}")

            # Print associated info
            for key, value in status_info.items():
                if key.startswith(component) and key != component:
                    print(f"  {key}: {Colors.OKCYAN}{value}{Colors.ENDC}")

        print(Colors.BOLD + "\n" + "=" * 80 + Colors.ENDC)

    except Exception as e:
        logger.error(f"Status check failed: {str(e)}")
        sys.exit(1)


@click.command()
@click.option("--domain", "-d", required=True, help="Base domain name")
@click.option("--blue-env", default="res-blue", help="Blue environment name")
@click.option("--green-env", default="res-green", help="Green environment name")
@click.option("--region", help="AWS region (defaults to session region)")
def test(domain: str, blue_env: str, green_env: str, region: Optional[str]):
    """Test the Lambda function manually

    This invokes the Lambda function to verify it can process certificate renewals.
    """
    try:
        manager = AutoRenewalManager(domain, blue_env, green_env, region)
        result = manager.test_function()

        print(f"\n{Colors.OKGREEN}✓ Test completed{Colors.ENDC}")
        print(f"\nResult: {Colors.OKCYAN}{json.dumps(result, indent=2)}{Colors.ENDC}")

    except Exception as e:
        logger.error(f"Test failed: {str(e)}")
        sys.exit(1)


cli.add_command(setup)
cli.add_command(teardown)
cli.add_command(status)
cli.add_command(test)

if __name__ == "__main__":
    cli()
