# Blue/Green Manager for RES

Comprehensive toolset for managing blue/green deployments of Research and Engineering Studio (RES) on AWS environments.

## Overview

This package provides a unified command-line interface for managing SSL/TLS certificates and DNS records for RES blue/green deployments. The tools enable zero-downtime deployments and easy rollback capabilities.

## Quick Start

After installation, use the `res-blue-green` command:

```bash
# Create wildcard certificate for web and VDI (recommended)
res-blue-green cert --domain example.com --auto-validate

# Create CNAME records
res-blue-green cname create \
  --domain example.com \
  --web-target web-lb.amazonaws.com \
  --vdi-target vdi-lb.amazonaws.com

# Update CNAME records to switch traffic
res-blue-green cname create \
  --domain example.com \
  --web-target green-web-lb.amazonaws.com \
  --vdi-target green-vdi-lb.amazonaws.com
