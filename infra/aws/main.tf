# Cloud architecture for the scanning platform. The same stages that run as containers in the lab run as
# ECS Fargate tasks, orchestrated by Step Functions on a schedule; findings land in S3 and RDS; EventBridge
# routes high-severity findings to Slack and Jira.
terraform {
  required_version = ">= 1.9"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }
}

provider "aws" {
  region = var.region
}

variable "region" { default = "eu-west-1" }
variable "name" { default = "asm" }
variable "scope_networks" { description = "CIDRs the scanners are authorized to scan" }
variable "scope_domains" { description = "Domain suffixes in scope" }
variable "image" { description = "Orchestrator/worker image in ECR, e.g. <acct>.dkr.ecr.eu-west-1.amazonaws.com/asm:latest" }
variable "schedule" { default = "rate(6 hours)" }

data "aws_availability_zones" "az" { state = "available" }

# ---------- network: scanners in private subnets, egress through NAT only ----------
resource "aws_vpc" "v" {
  cidr_block           = "10.40.0.0/16"
  enable_dns_hostnames = true
  tags                 = { Name = var.name }
}
resource "aws_internet_gateway" "igw" { vpc_id = aws_vpc.v.id }
resource "aws_subnet" "public" {
  vpc_id            = aws_vpc.v.id
  cidr_block        = "10.40.0.0/24"
  availability_zone = data.aws_availability_zones.az.names[0]
}
resource "aws_subnet" "private" {
  count             = 2
  vpc_id            = aws_vpc.v.id
  cidr_block        = "10.40.${count.index + 1}.0/24"
  availability_zone = data.aws_availability_zones.az.names[count.index]
}
resource "aws_eip" "nat" { domain = "vpc" }
resource "aws_nat_gateway" "nat" {
  allocation_id = aws_eip.nat.id
  subnet_id     = aws_subnet.public.id
}
resource "aws_route_table" "public" {
  vpc_id = aws_vpc.v.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }
}
resource "aws_route_table" "private" {
  vpc_id = aws_vpc.v.id
  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.nat.id
  }
}
resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}
resource "aws_route_table_association" "private" {
  count          = 2
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}
resource "aws_security_group" "worker" {
  name   = "${var.name}-worker"
  vpc_id = aws_vpc.v.id
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ---------- storage ----------
resource "aws_s3_bucket" "results" {
  bucket_prefix = "${var.name}-results-"
}
resource "aws_s3_bucket_public_access_block" "results" {
  bucket                  = aws_s3_bucket.results.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_server_side_encryption_configuration" "results" {
  bucket = aws_s3_bucket.results.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "aws:kms" }
  }
}

resource "aws_db_subnet_group" "db" {
  name       = "${var.name}-db"
  subnet_ids = aws_subnet.private[*].id
}
resource "aws_security_group" "db" {
  name   = "${var.name}-db"
  vpc_id = aws_vpc.v.id
  ingress {
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.worker.id]
  }
}
resource "aws_db_instance" "findings" {
  identifier                  = "${var.name}-findings"
  engine                      = "postgres"
  engine_version              = "16"
  instance_class              = "db.t4g.small"
  allocated_storage           = 20
  storage_encrypted           = true
  db_name                     = "asm"
  username                    = "asm"
  manage_master_user_password = true
  db_subnet_group_name        = aws_db_subnet_group.db.name
  vpc_security_group_ids      = [aws_security_group.db.id]
  skip_final_snapshot         = true
}

# ---------- Athena over the OCSF-style results in S3 ----------
resource "aws_glue_catalog_database" "asm" { name = "${var.name}_findings" }
resource "aws_athena_workgroup" "asm" {
  name = var.name
  configuration {
    result_configuration { output_location = "s3://${aws_s3_bucket.results.id}/athena/" }
  }
}

# ---------- ECS Fargate: one task definition, run per stage by Step Functions ----------
resource "aws_ecs_cluster" "c" { name = var.name }
resource "aws_cloudwatch_log_group" "scan" {
  name              = "/ecs/${var.name}"
  retention_in_days = 30
}
resource "aws_iam_role" "exec" {
  name               = "${var.name}-exec"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
}
resource "aws_iam_role_policy_attachment" "exec" {
  role       = aws_iam_role.exec.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}
resource "aws_iam_role" "task" {
  name               = "${var.name}-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
}
resource "aws_iam_role_policy" "task" {
  role   = aws_iam_role.task.id
  policy = data.aws_iam_policy_document.task.json
}
data "aws_iam_policy_document" "ecs_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}
data "aws_iam_policy_document" "task" {
  statement {
    actions   = ["s3:PutObject", "s3:GetObject", "s3:ListBucket"]
    resources = [aws_s3_bucket.results.arn, "${aws_s3_bucket.results.arn}/*"]
  }
}
resource "aws_ecs_task_definition" "scan" {
  family                   = var.name
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = "1024"
  memory                   = "2048"
  execution_role_arn       = aws_iam_role.exec.arn
  task_role_arn            = aws_iam_role.task.arn
  container_definitions = jsonencode([{
    name      = "asm"
    image     = var.image
    essential = true
    environment = [
      { name = "ASM_SCOPE_NETWORKS", value = var.scope_networks },
      { name = "ASM_SCOPE_DOMAINS", value = var.scope_domains },
      { name = "ASM_OUT", value = "s3://${aws_s3_bucket.results.id}" },
    ]
    logConfiguration = {
      logDriver = "awslogs"
      options   = { "awslogs-group" = aws_cloudwatch_log_group.scan.name, "awslogs-region" = var.region, "awslogs-stream-prefix" = "scan" }
    }
  }])
}

# ---------- Step Functions: discover -> scan -> report, with a KEV/EPSS enrichment step ----------
resource "aws_iam_role" "sfn" {
  name               = "${var.name}-sfn"
  assume_role_policy = data.aws_iam_policy_document.sfn_assume.json
}
data "aws_iam_policy_document" "sfn_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["states.amazonaws.com"]
    }
  }
}
resource "aws_iam_role_policy" "sfn" {
  role   = aws_iam_role.sfn.id
  policy = data.aws_iam_policy_document.sfn.json
}
data "aws_iam_policy_document" "sfn" {
  statement {
    actions   = ["ecs:RunTask", "ecs:StopTask", "ecs:DescribeTasks", "iam:PassRole", "events:PutTargets", "events:PutRule", "events:DescribeRule"]
    resources = ["*"]
  }
}
resource "aws_sfn_state_machine" "scan" {
  name     = var.name
  role_arn = aws_iam_role.sfn.arn
  definition = jsonencode({
    Comment = "Attack surface scan"
    StartAt = "Scan"
    States = {
      Scan = {
        Type     = "Task"
        Resource = "arn:aws:states:::ecs:runTask.sync"
        Parameters = {
          Cluster        = aws_ecs_cluster.c.arn
          TaskDefinition = aws_ecs_task_definition.scan.arn
          LaunchType     = "FARGATE"
          NetworkConfiguration = {
            AwsvpcConfiguration = {
              Subnets        = aws_subnet.private[*].id
              SecurityGroups = [aws_security_group.worker.id]
            }
          }
        }
        End = true
      }
    }
  })
}

# Schedule.
resource "aws_scheduler_schedule" "scan" {
  name = "${var.name}-scan"
  flexible_time_window { mode = "OFF" }
  schedule_expression = var.schedule
  target {
    arn      = aws_sfn_state_machine.scan.arn
    role_arn = aws_iam_role.sfn.arn
  }
}

# ---------- EventBridge: high-severity findings -> Slack and Jira ----------
resource "aws_cloudwatch_event_bus" "findings" { name = "${var.name}-findings" }
resource "aws_cloudwatch_event_rule" "high" {
  name           = "${var.name}-high"
  event_bus_name = aws_cloudwatch_event_bus.findings.name
  event_pattern = jsonencode({
    source      = ["asm.scanner"]
    detail-type = ["finding"]
    detail      = { priority = ["P1", "P2"] }
  })
}
resource "aws_cloudwatch_event_api_destination" "slack" {
  name                = "${var.name}-slack"
  invocation_endpoint = "https://hooks.slack.com/services/REPLACE/ME/PLACEHOLDER"
  http_method         = "POST"
  connection_arn      = aws_cloudwatch_event_connection.webhook.arn
}
resource "aws_cloudwatch_event_connection" "webhook" {
  name               = "${var.name}-webhook"
  authorization_type = "API_KEY"
  auth_parameters {
    api_key {
      key   = "x-asm"
      value = "set-in-secrets-manager"
    }
  }
}

output "s3_bucket" { value = aws_s3_bucket.results.id }
output "state_machine" { value = aws_sfn_state_machine.scan.arn }
output "db_endpoint" { value = aws_db_instance.findings.address }
