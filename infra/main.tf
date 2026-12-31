# Read-only role for running the accelerator against a sandbox account. It can look, and call one model. It cannot
# change anything: containment stays with a person, whatever the triage step proposes.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = var.region
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "cloudtrail_bucket" {
  type        = string
  description = "Bucket that already receives CloudTrail logs"
}

variable "operator_arn" {
  type        = string
  description = "IAM role or user allowed to assume this role"
}

variable "bedrock_model_arn" {
  type        = string
  description = "The one model the triage step may call"
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [var.operator_arn]
    }
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
  }
}

data "aws_iam_policy_document" "read_only" {
  statement {
    sid       = "ReadTrail"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::${var.cloudtrail_bucket}/AWSLogs/*"]
  }
  statement {
    sid       = "ListTrail"
    actions   = ["s3:ListBucket"]
    resources = ["arn:aws:s3:::${var.cloudtrail_bucket}"]
  }
  statement {
    sid       = "Inventory"
    actions   = ["ec2:DescribeInstances"]
    resources = ["*"] # Describe calls do not support resource-level permissions
  }
  statement {
    sid       = "OneModel"
    actions   = ["bedrock:InvokeModel"]
    resources = [var.bedrock_model_arn]
  }
}

resource "aws_iam_role" "accelerator" {
  name                 = "risk-accelerator-read-only"
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "accelerator" {
  name   = "read-only"
  role   = aws_iam_role.accelerator.id
  policy = data.aws_iam_policy_document.read_only.json
}

output "role_arn" {
  value = aws_iam_role.accelerator.arn
}
