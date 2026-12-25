resource "aws_s3_bucket" "receipts" {
  bucket = "citrus-lab-receipts"
  acl    = "public-read"
}

resource "aws_iam_role_policy" "api" {
  name = "citrus-api"
  role = "citrus-api"
  policy = <<POLICY
{
  "Version": "2012-10-17",
  "Statement": [{ "Effect": "Allow", "Action": "*", "Resource": "*" }]
}
POLICY
}

resource "aws_security_group" "api" {
  name = "citrus-api"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
