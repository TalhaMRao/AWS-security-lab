# Only exists once fixed=true (the broken version has no trail at all)
resource "aws_s3_bucket" "logs" {
  count         = var.fixed ? 1 : 0
  bucket        = "seclab-logs-${random_id.suffix.hex}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "logs" {
  count                   = var.fixed ? 1 : 0
  bucket                  = aws_s3_bucket.logs[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_caller_identity" "me" {}

locals {
  trail_name = "seclab-trail-${random_id.suffix.hex}"
  trail_arn  = "arn:aws:cloudtrail:${var.region}:${data.aws_caller_identity.me.account_id}:trail/${local.trail_name}"
}

resource "aws_s3_bucket_policy" "logs" {
  count      = var.fixed ? 1 : 0
  bucket     = aws_s3_bucket.logs[0].id
  depends_on = [aws_s3_bucket_public_access_block.logs]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "TrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.logs[0].arn
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
      },
      {
        Sid       = "TrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.logs[0].arn}/AWSLogs/${data.aws_caller_identity.me.account_id}/*"
        Condition = {
          StringEquals = {
            "aws:SourceArn" = local.trail_arn
            "s3:x-amz-acl"  = "bucket-owner-full-control"
          }
        }
      }
    ]
  })
}

resource "aws_cloudtrail" "main" {
  count                         = var.fixed ? 1 : 0
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.logs[0].id
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  depends_on                    = [aws_s3_bucket_policy.logs]
}

# Email me if a port gets opened to 0.0.0.0/0
resource "aws_sns_topic" "alerts" {
  count = var.fixed ? 1 : 0
  name  = "seclab-alerts-${random_id.suffix.hex}"
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.fixed && var.alert_email != "" ? 1 : 0
  topic_arn = aws_sns_topic.alerts[0].arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_cloudwatch_event_rule" "open_to_world" {
  count       = var.fixed ? 1 : 0
  name        = "seclab-open-to-world-${random_id.suffix.hex}"
  description = "Security group rule added for 0.0.0.0/0"
  event_pattern = jsonencode({
    source        = ["aws.ec2"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventName         = ["AuthorizeSecurityGroupIngress"]
      requestParameters = { ipPermissions = { items = { ipRanges = { items = { cidrIp = ["0.0.0.0/0"] } } } } }
    }
  })
}

resource "aws_cloudwatch_event_target" "email" {
  count = var.fixed ? 1 : 0
  rule  = aws_cloudwatch_event_rule.open_to_world[0].name
  arn   = aws_sns_topic.alerts[0].arn
}

resource "aws_sns_topic_policy" "events" {
  count = var.fixed ? 1 : 0
  arn   = aws_sns_topic.alerts[0].arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = aws_sns_topic.alerts[0].arn
    }]
  })
}
