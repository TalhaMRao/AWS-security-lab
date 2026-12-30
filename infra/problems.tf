# Public bucket with fake customer records
resource "aws_s3_bucket" "data" {
  bucket        = "seclab-data-${random_id.suffix.hex}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = var.fixed
  block_public_policy     = var.fixed
  ignore_public_acls      = var.fixed
  restrict_public_buckets = var.fixed
}

resource "aws_s3_bucket_policy" "public_read" {
  count      = var.fixed ? 0 : 1
  bucket     = aws_s3_bucket.data.id
  depends_on = [aws_s3_bucket_public_access_block.data]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PublicRead"
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.data.arn}/*"
    }]
  })
}

resource "aws_s3_object" "fake_customers" {
  bucket  = aws_s3_bucket.data.id
  key     = "customers.csv"
  content = "id,name,email\n1,Test Person,test@example.com\n2,Sample User,sample@example.com\n"
}

# SSH open to everyone. Nothing is attached to this group.
resource "aws_security_group" "web" {
  name        = "seclab-web-${random_id.suffix.hex}"
  description = "Security lab web tier"
  vpc_id      = data.aws_vpc.default.id
}

resource "aws_vpc_security_group_ingress_rule" "ssh_world" {
  count             = var.fixed ? 0 : 1
  security_group_id = aws_security_group.web.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
}

# Admin attached straight to a user. No password or keys, so nobody can use it.
resource "aws_iam_user" "ops" {
  name          = "seclab-ops-${random_id.suffix.hex}"
  force_destroy = true
}

resource "aws_iam_user_policy_attachment" "admin" {
  count      = var.fixed ? 0 : 1
  user       = aws_iam_user.ops.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

# Fixed version: read-only, through a group
resource "aws_iam_group" "auditors" {
  count = var.fixed ? 1 : 0
  name  = "seclab-auditors-${random_id.suffix.hex}"
}

resource "aws_iam_group_policy_attachment" "audit" {
  count      = var.fixed ? 1 : 0
  group      = aws_iam_group.auditors[0].name
  policy_arn = "arn:aws:iam::aws:policy/SecurityAudit"
}

resource "aws_iam_user_group_membership" "ops" {
  count  = var.fixed ? 1 : 0
  user   = aws_iam_user.ops.name
  groups = [aws_iam_group.auditors[0].name]
}
