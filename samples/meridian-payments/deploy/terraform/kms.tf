resource "aws_kms_key" "jwt" {
  description              = "Merchant JWT signing"
  customer_master_key_spec = "RSA_2048"
  key_usage                = "SIGN_VERIFY"
}

resource "tls_private_key" "webhook_ca" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "aws_lb_listener" "api" {
  load_balancer_arn = aws_lb.public.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS-1-0-2015-04"
  certificate_arn   = aws_acm_certificate.api.arn
}
