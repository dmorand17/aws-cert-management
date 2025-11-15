#!/usr/bin/env python3
"""
CNAME Manager for RES Deployment

Manages CNAME records for RES deployments, creating CNAME records
for web.$DOMAIN and vdi.$DOMAIN pointing to the appropriate RES load balancers.
"""

import boto3
import time
import sys
import logging
import click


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
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


class DNSManager:
    def __init__(self, domain: str):
        """
        Initialize DNS Manager

        Args:
            domain: Base domain name (e.g., example.com)
        """
        self.domain = domain
        self.route53_client = boto3.client("route53")

    def get_hosted_zone_id(self) -> str:
        """Find Route53 hosted zone ID for the domain"""
        logger.info(f"Finding hosted zone for {self.domain}...")

        response = self.route53_client.list_hosted_zones_by_name(
            DNSName=f"{self.domain}.", MaxItems="1"
        )

        if not response["HostedZones"]:
            raise Exception(f"No hosted zone found for {self.domain}")

        hosted_zone = response["HostedZones"][0]

        # Verify the zone name matches our domain
        if not hosted_zone["Name"].rstrip(".") == self.domain:
            raise Exception(
                f"Hosted zone mismatch. Expected {self.domain}, found {hosted_zone['Name']}"
            )

        zone_id = hosted_zone["Id"].split("/")[-1]
        logger.info(f"Hosted Zone ID: {zone_id}")
        return zone_id

    def create_cname_records(
        self, zone_id: str, web_target: str, vdi_target: str, ttl: int = 300
    ):
        """
        Create CNAME records for web and vdi endpoints

        Args:
            zone_id: Route53 hosted zone ID
            web_target: Target DNS name for web endpoint
            vdi_target: Target DNS name for vdi endpoint
            ttl: TTL for DNS records in seconds
        """
        web_cname = f"web.{self.domain}"
        vdi_cname = f"vdi.{self.domain}"

        logger.info("Creating CNAME records...")
        logger.info(f"  {web_cname} -> {web_target}")
        logger.info(f"  {vdi_cname} -> {vdi_target}")

        changes = [
            {
                "Action": "UPSERT",
                "ResourceRecordSet": {
                    "Name": web_cname,
                    "Type": "CNAME",
                    "TTL": ttl,
                    "ResourceRecords": [{"Value": web_target}],
                },
            },
            {
                "Action": "UPSERT",
                "ResourceRecordSet": {
                    "Name": vdi_cname,
                    "Type": "CNAME",
                    "TTL": ttl,
                    "ResourceRecords": [{"Value": vdi_target}],
                },
            },
        ]

        response = self.route53_client.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={
                "Comment": "RES CNAME records",
                "Changes": changes,
            },
        )

        change_id = response["ChangeInfo"]["Id"]
        logger.info(f"Change ID: {change_id}")
        logger.info("✓ CNAME records created successfully")

        return change_id

    def delete_cname_records(self, zone_id: str):
        """
        Delete CNAME records for the environment

        Args:
            zone_id: Route53 hosted zone ID
        """
        web_cname = f"web.{self.domain}"
        vdi_cname = f"vdi.{self.domain}"

        logger.info("Deleting CNAME records...")
        logger.info(f"  {web_cname}")
        logger.info(f"  {vdi_cname}")

        # First, get the existing records to delete them properly
        try:
            response = self.route53_client.list_resource_record_sets(
                HostedZoneId=zone_id,
                StartRecordName=web_cname,
                StartRecordType="CNAME",
                MaxItems="10",
            )

            changes = []

            for record in response["ResourceRecordSets"]:
                if (
                    record["Name"].rstrip(".") in [web_cname, vdi_cname]
                    and record["Type"] == "CNAME"
                ):
                    changes.append({"Action": "DELETE", "ResourceRecordSet": record})

            if not changes:
                logger.info("No CNAME records found to delete")
                return None

            response = self.route53_client.change_resource_record_sets(
                HostedZoneId=zone_id,
                ChangeBatch={
                    "Comment": "Delete RES CNAME records",
                    "Changes": changes,
                },
            )

            change_id = response["ChangeInfo"]["Id"]
            logger.info(f"Change ID: {change_id}")
            logger.info("✓ CNAME records deleted successfully")

            return change_id

        except self.route53_client.exceptions.InvalidChangeBatch as e:
            logger.warning(f"Could not delete records: {str(e)}")
            return None

    def wait_for_propagation(self, change_id: str, timeout: int = 300) -> bool:
        """
        Wait for Route53 changes to propagate

        Args:
            change_id: Route53 change ID
            timeout: Maximum time to wait in seconds

        Returns:
            True if changes propagated, False if timeout
        """
        logger.info("Waiting for DNS changes to propagate...")

        start_time = time.time()
        while time.time() - start_time < timeout:
            response = self.route53_client.get_change(Id=change_id)
            status = response["ChangeInfo"]["Status"]

            if status == "INSYNC":
                logger.info("✓ DNS changes propagated successfully")
                return True

            logger.debug(f"Change status: {status}")
            time.sleep(5)

        logger.warning("Timeout waiting for DNS propagation")
        return False


@click.group()
@click.option(
    "--verbose",
    "-v",
    is_flag=True,
    help="Enable verbose logging (DEBUG level)",
)
@click.pass_context
def cli(ctx, verbose):
    """Manage CNAME records for RES deployment"""
    if verbose:
        logging.getLogger().setLevel(logging.DEBUG)
        logger.setLevel(logging.DEBUG)

    ctx.ensure_object(dict)

    # Show deprecation warning if accessed via 'dns' command
    import sys

    if len(sys.argv) > 1 and sys.argv[1] == "dns":
        print(f"\n{Colors.WARNING}{Colors.BOLD}⚠️  DEPRECATION WARNING ⚠️{Colors.ENDC}")
        print(
            f"{Colors.WARNING}The 'dns' command is deprecated. Please use 'cname' instead.{Colors.ENDC}"
        )
        print(
            f"{Colors.WARNING}Example: res-blue-green cname create --domain example.com ...{Colors.ENDC}\n"
        )


@cli.command()
@click.option(
    "--domain",
    "-d",
    required=True,
    help="Base domain name (e.g., example.com)",
)
@click.option(
    "--web-target",
    required=True,
    help="Target DNS name for web endpoint (load balancer DNS)",
)
@click.option(
    "--vdi-target",
    required=True,
    help="Target DNS name for vdi endpoint (load balancer DNS)",
)
@click.option(
    "--ttl",
    default=300,
    type=int,
    help="TTL for DNS records in seconds",
    show_default=True,
)
@click.option(
    "--wait",
    is_flag=True,
    help="Wait for DNS changes to propagate",
)
def create(
    domain: str,
    web_target: str,
    vdi_target: str,
    ttl: int,
    wait: bool,
):
    """Create CNAME records for RES

    This will create:
    - web.DOMAIN -> web-target
    - vdi.DOMAIN -> vdi-target
    """
    try:
        manager = DNSManager(domain)
        zone_id = manager.get_hosted_zone_id()

        change_id = manager.create_cname_records(zone_id, web_target, vdi_target, ttl)

        if wait and change_id:
            manager.wait_for_propagation(change_id)

        print(f"\n{Colors.OKGREEN}✓ CNAME records created successfully{Colors.ENDC}")
        print(
            f"\n{Colors.BOLD}Web endpoint:{Colors.ENDC} {Colors.OKCYAN}https://web.{domain}{Colors.ENDC}"
        )
        print(
            f"{Colors.BOLD}VDI endpoint:{Colors.ENDC} {Colors.OKCYAN}https://vdi.{domain}{Colors.ENDC}"
        )

    except Exception as e:
        logger.error(f"Failed to create CNAME records: {str(e)}")
        sys.exit(1)


@cli.command()
@click.option(
    "--domain",
    "-d",
    required=True,
    help="Base domain name (e.g., example.com)",
)
@click.option(
    "--wait",
    is_flag=True,
    help="Wait for DNS changes to propagate",
)
def delete(domain: str, wait: bool):
    """Delete CNAME records for RES"""
    try:
        manager = DNSManager(domain)
        zone_id = manager.get_hosted_zone_id()
        change_id = manager.delete_cname_records(zone_id)

        if wait and change_id:
            manager.wait_for_propagation(change_id)

        print(f"\n{Colors.OKGREEN}✓ CNAME records deleted successfully{Colors.ENDC}")

    except Exception as e:
        logger.error(f"Failed to delete CNAME records: {str(e)}")
        sys.exit(1)


if __name__ == "__main__":
    cli()
