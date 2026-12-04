resource "tls_private_key" "headend" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_private_key" "device_ca" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "aws_kms_key" "firmware_signing" {
  description              = "Firmware signing"
  customer_master_key_spec = "ECC_NIST_P256"
  key_usage                = "SIGN_VERIFY"
}

resource "aws_lb_listener" "telemetry" {
  load_balancer_arn = aws_lb.telemetry.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-2016-08"
  certificate_arn   = aws_acm_certificate.telemetry.arn
}
