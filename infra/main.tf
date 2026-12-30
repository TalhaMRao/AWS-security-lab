# fixed=false builds the broken version, fixed=true the repaired one.
# No EC2, so no compute bill.
terraform {
  required_version = ">= 1.9"
  required_providers {
    aws    = { source = "hashicorp/aws", version = "~> 6.0" }
    random = { source = "hashicorp/random", version = "~> 3.0" }
  }
}

provider "aws" {
  region = var.region
  default_tags { tags = { project = "security-lab" } }
}

variable "region" {
  type    = string
  default = "ca-central-1"
}

variable "fixed" {
  type        = bool
  default     = false
  description = "false = broken on purpose, true = fixed"
}

variable "alert_email" {
  type        = string
  default     = ""
  description = "Email for alerts (only used when fixed=true)"
}

resource "random_id" "suffix" {
  byte_length = 4
}

data "aws_vpc" "default" {
  default = true
}

output "security_group_id" {
  value = aws_security_group.web.id
}

output "data_bucket" {
  value = aws_s3_bucket.data.id
}
