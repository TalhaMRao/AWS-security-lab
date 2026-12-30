# Points Terraform at the local emulator. Only used by emulator-run.sh.
provider "aws" {
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  s3_use_path_style           = true
  endpoints {
    cloudtrail = "http://localhost:5000"
    ec2        = "http://localhost:5000"
    events     = "http://localhost:5000"
    iam        = "http://localhost:5000"
    s3         = "http://localhost:5000"
    s3control  = "http://localhost:5000"
    sns        = "http://localhost:5000"
    sts        = "http://localhost:5000"
  }
}
