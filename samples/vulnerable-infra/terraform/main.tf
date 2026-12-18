# INTENTIONALLY INSECURE demo Terraform
resource "aws_security_group" "open" {
  name = "demo-open"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_s3_bucket" "public" {
  bucket = "demo-public-bucket"
  acl    = "public-read"
}
