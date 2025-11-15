#!/usr/bin/env python3
"""
RES Blue/Green Deployment Manager CLI

Unified command-line interface for managing RES blue/green deployments,
including certificate management and CNAME record management.

The 'cert' command creates a single wildcard certificate that serves both
web application and VDI needs, eliminating the need for separate VDI certificates.
"""

import click

from blue_green_manager.certificate_manager import cert, vdi, update_secrets
from blue_green_manager.dns_manager import cli as cname_cli


@click.group()
def cli():
    """RES Blue/Green Deployment Manager

    Manage certificates and DNS for RES (Research and Engineering Studio)
    blue/green deployments.

    \b
    Commands:
      cert            Create wildcard certificate for web application AND VDI (exports to Secrets Manager)
      vdi             DEPRECATED - Use 'cert' command instead
      update-secrets  Update Secrets Manager with renewed certificates from ACM
      cname           Manage CNAME records for blue/green deployments

    \b
    Examples:
      # Create wildcard certificate for web and VDI (recommended)
      res-blue-green cert --domain example.com --auto-validate

      # Update Secrets Manager after ACM auto-renewal (manual)
      res-blue-green update-secrets --domain example.com

      # Create CNAME records
      res-blue-green cname create --domain example.com --web-target web-lb.amazonaws.com --vdi-target vdi-lb.amazonaws.com

      # Delete CNAME records
      res-blue-green cname delete --domain example.com
    """
    pass


# Add certificate management commands
cli.add_command(cert)
cli.add_command(vdi)
cli.add_command(update_secrets, name="update-secrets")

# Add CNAME management commands as a subgroup
cli.add_command(cname_cli, name="cname")

# Add deprecated 'dns' alias for backward compatibility
cli.add_command(cname_cli, name="dns", hidden=True)


if __name__ == "__main__":
    cli()
