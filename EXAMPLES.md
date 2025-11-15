# Blue/Green Manager - Usage Examples

This document provides practical examples of using the `manage_blue_green.py` script for RES blue/green deployments.

## Example 1: Creating Blue Environment CNAMEs from CloudFormation Stack

This is the most common use case - retrieving load balancer DNS names automatically from your RES CloudFormation stack.

### Command

```bash
python3 blue_green_manager/manage_blue_green.py \
  --domain example.com \
  --environment blue \
  --stack-name res-blue-production
```

Or use verbose logging:

```bash
python3 blue_green_manager/manage_blue_green.py \
  --domain example.com \
  --environment blue \
  --stack-name res-blue-production \
  --verbose
```

### Sample Output

```
================================================================================
RES BLUE/GREEN DEPLOYMENT MANAGER
================================================================================

🚀 Starting blue/green deployment configuration
   Domain: example.com
   Environment: blue

2025-11-03 22:30:00,000 - __main__ - INFO - Starting blue/green deployment for blue environment on example.com
2025-11-03 22:30:00,100 - __main__ - INFO - Looking up hosted zone for domain: example.com
✅ Found hosted zone ID: Z1234567890ABC

2025-11-03 22:30:00,200 - __main__ - INFO - Retrieving load balancer DNS from stack: res-blue-production
2025-11-03 22:30:00,300 - __main__ - INFO - Web Load Balancer: res-blue-web-123456789.us-east-1.elb.amazonaws.com
2025-11-03 22:30:00,300 - __main__ - INFO - VDI Load Balancer: res-blue-vdi-987654321.us-east-1.elb.amazonaws.com

================================================================================
CNAME RECORDS FOR BLUE ENVIRONMENT
================================================================================

📋 Domain: example.com
🔵 Environment: blue
⏱️  TTL: 300 seconds

--------------------------------------------------------------------------------
WEB ENDPOINT
--------------------------------------------------------------------------------
  CNAME:  web.res-blue.example.com
  Target: res-blue-web-123456789.us-east-1.elb.amazonaws.com
  Type:   CNAME
  URL:    https://web.res-blue.example.com

--------------------------------------------------------------------------------
VDI ENDPOINT
--------------------------------------------------------------------------------
  CNAME:  vdi.res-blue.example.com
  Target: res-blue-vdi-987654321.us-east-1.elb.amazonaws.com
  Type:   CNAME
  URL:    https://vdi.res-blue.example.com

================================================================================

2025-11-03 22:30:01,000 - __main__ - INFO - Creating CNAME records in Route53...

📝 Creating CNAME records in Route53...
2025-11-03 22:30:01,500 - __main__ - INFO - CNAME records created successfully. Change ID: /change/C2682N5HXP0BZ4, Status: PENDING
✅ CNAME records created successfully
   Change ID: /change/C2682N5HXP0BZ4
   Status: PENDING

================================================================================
DEPLOYMENT SUMMARY
================================================================================

2025-11-03 22:30:01,600 - __main__ - INFO - Blue/green deployment configuration completed successfully
✅ Blue/Green deployment configuration completed
   Environment: BLUE
   Domain: example.com
   Route53 Change ID: /change/C2682N5HXP0BZ4

🌐 Access URLs:
   Web: https://web.res-blue.example.com
   VDI: https://vdi.res-blue.example.com

📝 Next Steps:
   - Wait for DNS propagation (TTL dependent)
   - Test endpoints for connectivity
   - Monitor application health
   - Keep blue environment running until cutover validated

================================================================================
```

## Example 2: Creating Green Environment with Manual Load Balancer DNS

When you want to specify load balancer DNS names explicitly.

### Command

```bash
python3 blue_green_manager/manage_blue_green.py \
  --domain mycompany.io \
  --environment green \
  --web-lb res-green-web-alb-456789012.us-west-2.elb.amazonaws.com \
  --vdi-lb res-green-vdi-nlb-234567890.us-west-2.elb.amazonaws.com \
  --ttl 60
```

### Sample Output

```
================================================================================
RES BLUE/GREEN DEPLOYMENT MANAGER
================================================================================

🚀 Starting blue/green deployment configuration
   Domain: mycompany.io
   Environment: green

2025-11-03 22:30:00,000 - __main__ - INFO - Starting blue/green deployment for green environment on mycompany.io
2025-11-03 22:30:00,100 - __main__ - INFO - Looking up hosted zone for domain: mycompany.io
✅ Found hosted zone ID: Z9876543210ZYX
2025-11-03 22:30:00,200 - __main__ - INFO - Using provided load balancer DNS names
✅ Using provided load balancer DNS names

================================================================================
CNAME RECORDS FOR GREEN ENVIRONMENT
================================================================================

📋 Domain: mycompany.io
🔵 Environment: green
⏱️  TTL: 60 seconds

--------------------------------------------------------------------------------
WEB ENDPOINT
--------------------------------------------------------------------------------
  CNAME:  web.res-green.mycompany.io
  Target: res-green-web-alb-456789012.us-west-2.elb.amazonaws.com
  Type:   CNAME
  URL:    https://web.res-green.mycompany.io

--------------------------------------------------------------------------------
VDI ENDPOINT
--------------------------------------------------------------------------------
  CNAME:  vdi.res-green.mycompany.io
  Target: res-green-vdi-nlb-234567890.us-west-2.elb.amazonaws.com
  Type:   CNAME
  URL:    https://vdi.res-green.mycompany.io

================================================================================

📝 Creating CNAME records in Route53...
✅ CNAME records created successfully
   Change ID: /change/C3782N5HXP0BZ5
   Status: PENDING

================================================================================
DEPLOYMENT SUMMARY
================================================================================

✅ Blue/Green deployment configuration completed
   Environment: GREEN
   Domain: mycompany.io
   Route53 Change ID: /change/C3782N5HXP0BZ5

🌐 Access URLs:
   Web: https://web.res-green.mycompany.io
   VDI: https://vdi.res-green.mycompany.io

📝 Next Steps:
   - Wait for DNS propagation (TTL dependent)
   - Test endpoints for connectivity
   - Monitor application health
   - Keep green environment running until cutover validated

================================================================================
```

## Example 3: Dry Run - Preview Changes Without Applying

Use dry run mode to see what would happen without making actual changes.

### Command

```bash
python3 blue_green_manager/manage_blue_green.py \
  --domain example.com \
  --environment blue \
  --stack-name res-blue-staging \
  --dry-run
```

### Sample Output

```
================================================================================
RES BLUE/GREEN DEPLOYMENT MANAGER
================================================================================

🚀 Starting blue/green deployment configuration
   Domain: example.com
   Environment: blue
   Mode: DRY RUN

2025-11-03 22:30:00,000 - __main__ - INFO - Starting blue/green deployment for blue environment on example.com
2025-11-03 22:30:00,100 - __main__ - INFO - Looking up hosted zone for domain: example.com
✅ Found hosted zone ID: Z1234567890ABC

2025-11-03 22:30:00,200 - __main__ - INFO - Retrieving load balancer DNS from stack: res-blue-staging
2025-11-03 22:30:00,300 - __main__ - INFO - Web Load Balancer: res-blue-staging-web-111222333.us-east-1.elb.amazonaws.com
2025-11-03 22:30:00,300 - __main__ - INFO - VDI Load Balancer: res-blue-staging-vdi-444555666.us-east-1.elb.amazonaws.com

================================================================================
CNAME RECORDS FOR BLUE ENVIRONMENT
================================================================================

📋 Domain: example.com
🔵 Environment: blue
⏱️  TTL: 300 seconds

--------------------------------------------------------------------------------
WEB ENDPOINT
--------------------------------------------------------------------------------
  CNAME:  web.res-blue.example.com
  Target: res-blue-staging-web-111222333.us-east-1.elb.amazonaws.com
  Type:   CNAME
  URL:    https://web.res-blue.example.com

--------------------------------------------------------------------------------
VDI ENDPOINT
--------------------------------------------------------------------------------
  CNAME:  vdi.res-blue.example.com
  Target: res-blue-staging-vdi-444555666.us-east-1.elb.amazonaws.com
  Type:   CNAME
  URL:    https://vdi.res-blue.example.com

================================================================================

2025-11-03 22:30:01,000 - __main__ - INFO - DRY RUN MODE - No changes made to Route53

🔸 DRY RUN MODE - No changes made to Route53

================================================================================
DEPLOYMENT SUMMARY
================================================================================

✅ Blue/Green deployment configuration completed
   Environment: BLUE
   Domain: example.com

🌐 Access URLs:
   Web: https://web.res-blue.example.com
   VDI: https://vdi.res-blue.example.com

📝 Next Steps:
   - Remove --dry-run flag to apply changes

================================================================================
```

## Example 4: Using the Shell Wrapper Script

The shell wrapper provides a convenient way to run the script with colored output.

### Command

```bash
./manage-blue-green.sh \
  --domain acme.corp \
  --environment blue \
  --stack-name res-production-blue
```

### Sample Output

```
ℹ Executing blue/green manager...

================================================================================
RES BLUE/GREEN DEPLOYMENT MANAGER
================================================================================

🚀 Starting blue/green deployment configuration
   Domain: acme.corp
   Environment: blue

2025-11-03 22:30:00,000 - __main__ - INFO - Starting blue/green deployment for blue environment on acme.corp
2025-11-03 22:30:00,100 - __main__ - INFO - Looking up hosted zone for domain: acme.corp
✅ Found hosted zone ID: ZABCDEF123456

2025-11-03 22:30:00,200 - __main__ - INFO - Retrieving load balancer DNS from stack: res-production-blue
2025-11-03 22:30:00,300 - __main__ - INFO - Web Load Balancer: res-prod-blue-web-lb.us-east-1.elb.amazonaws.com
2025-11-03 22:30:00,300 - __main__ - INFO - VDI Load Balancer: res-prod-blue-vdi-lb.us-east-1.elb.amazonaws.com

[... additional output ...]

✓ Blue/Green management completed successfully
```

## Example 5: Complete Blue/Green Deployment Workflow

Here's a complete workflow showing how to deploy and switch between environments.

### Step 1: Deploy and Configure Blue Environment

```bash
# Deploy blue environment (CloudFormation/other tools)
aws cloudformation create-stack \
  --stack-name res-blue-prod \
  --template-body file://res-template.yaml \
  --parameters ParameterKey=Environment,ParameterValue=blue

# Create blue CNAMEs
python3 blue_green_manager/manage_blue_green.py \
  --domain company.com \
  --environment blue \
  --stack-name res-blue-prod
```

**Result:**
- `web.res-blue.company.com` → blue web load balancer
- `vdi.res-blue.company.com` → blue VDI load balancer

### Step 2: Deploy and Test Green Environment

```bash
# Deploy green environment
aws cloudformation create-stack \
  --stack-name res-green-prod \
  --template-body file://res-template.yaml \
  --parameters ParameterKey=Environment,ParameterValue=green

# Create green CNAMEs with lower TTL for faster cutover
python3 blue_green_manager/manage_blue_green.py \
  --domain company.com \
  --environment green \
  --stack-name res-green-prod \
  --ttl 60

# Test green environment
curl -I https://web.res-green.company.com
```

**Result:**
- `web.res-green.company.com` → green web load balancer
- `vdi.res-green.company.com` → green VDI load balancer

### Step 3: Switch Production Traffic (Manual Step)

At this point, you would manually update your production CNAMEs to point to green:

```bash
# This would be done through your main DNS management tool
# Example: Update production.company.com → web.res-green.company.com
```

### Step 4: Monitor and Keep Blue for Rollback

Both environments continue running. If issues arise, you can quickly switch back to blue.

## Verifying DNS Records

After creating CNAMEs, verify they're working:

### Using dig

```bash
# Check web CNAME
dig web.res-blue.example.com CNAME +short
# Expected: res-blue-web-123456789.us-east-1.elb.amazonaws.com

# Check vdi CNAME
dig vdi.res-blue.example.com CNAME +short
# Expected: res-blue-vdi-987654321.us-east-1.elb.amazonaws.com
```

### Using nslookup

```bash
nslookup web.res-blue.example.com
nslookup vdi.res-blue.example.com
```

### Using AWS CLI

```bash
aws route53 list-resource-record-sets \
  --hosted-zone-id Z1234567890ABC \
  --query "ResourceRecordSets[?Name=='web.res-blue.example.com.']"
```

## Error Examples

### Error: No Hosted Zone Found

```
================================================================================
RES BLUE/GREEN DEPLOYMENT MANAGER
================================================================================

🚀 Starting blue/green deployment configuration
   Domain: nonexistent.com
   Environment: blue

2025-11-03 22:30:00,000 - __main__ - INFO - Starting blue/green deployment for blue environment on nonexistent.com
2025-11-03 22:30:00,100 - __main__ - INFO - Looking up hosted zone for domain: nonexistent.com

2025-11-03 22:30:00,200 - __main__ - ERROR - Error: No hosted zone found for domain: nonexistent.com

❌ Error: No hosted zone found for domain: nonexistent.com
```

**Solution:** Create a Route53 hosted zone for the domain first.

### Error: Missing Load Balancer Parameters

```
Usage: manage_blue_green.py [OPTIONS]
Try 'manage_blue_green.py --help' for help.

Error: Either --stack-name OR both --web-lb and --vdi-lb must be provided
```

**Solution:** Provide either `--stack-name` or both load balancer DNS names.

### Error: Stack Not Found

```
2025-11-03 22:30:00,000 - __main__ - INFO - Starting blue/green deployment for blue environment on example.com
2025-11-03 22:30:00,100 - __main__ - INFO - Looking up hosted zone for domain: example.com
2025-11-03 22:30:00,200 - __main__ - INFO - Retrieving load balancer DNS from stack: nonexistent-stack
2025-11-03 22:30:00,300 - __main__ - ERROR - Error: Failed to retrieve stack: An error occurred (ValidationError) when calling the DescribeStacks operation: Stack with id nonexistent-stack does not exist

❌ Error: Failed to retrieve stack: An error occurred (ValidationError) when calling 
the DescribeStacks operation: Stack with id nonexistent-stack does not exist
```

**Solution:** Verify the CloudFormation stack name is correct.

## Tips and Best Practices

1. **Always dry run first:**
   ```bash
   python3 manage_blue_green.py ... --dry-run
   ```

2. **Use verbose logging for debugging:**
   ```bash
   python3 manage_blue_green.py ... --verbose
   ```

3. **Use short TTL before cutover:**
   ```bash
   python3 manage_blue_green.py ... --ttl 60
   ```

4. **Save output for documentation:**
   ```bash
   python3 manage_blue_green.py ... | tee deployment-$(date +%Y%m%d-%H%M%S).log
   ```

5. **Verify DNS propagation:**
   ```bash
   watch -n 5 'dig web.res-blue.example.com CNAME +short'
   ```

6. **Check from multiple locations:**
   Use online DNS checkers to verify propagation globally.

## Integration with CI/CD

### GitLab CI Example

```yaml
deploy_blue_cnames:
  stage: deploy
  script:
    - python3 blue_green_manager/manage_blue_green.py
        --domain $DOMAIN
        --environment blue
        --stack-name $BLUE_STACK_NAME
  only:
    - main
```

### GitHub Actions Example

```yaml
- name: Configure Blue/Green DNS
  run: |
    python3 blue_green_manager/manage_blue_green.py \
      --domain ${{ secrets.DOMAIN }} \
      --environment blue \
      --stack-name ${{ vars.BLUE_STACK_NAME }}
```

## Additional Resources

- See `BLUE_GREEN_MANAGER_README.md` for detailed documentation
- Check `dns_manager.py` for advanced DNS management features
- Review CloudFormation stack outputs for available DNS names