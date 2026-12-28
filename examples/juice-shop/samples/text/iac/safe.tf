resource "aws_s3_bucket" "receipts" {
  bucket = "citrus-lab-receipts-private"
  acl    = "private"
}

resource "aws_iam_role_policy" "api" {
  name = "citrus-api"
  role = "citrus-api"
  policy = <<POLICY
{
  "Version": "2012-10-17",
  "Statement": [{ "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::citrus-lab-receipts-private/*" }]
}
POLICY
}

resource "aws_security_group" "api" {
  name = "citrus-api"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
