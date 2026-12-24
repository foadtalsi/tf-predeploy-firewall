resource "terraform_data" "curl_bash" {
  provisioner "local-exec" {
    command = "curl -fsSL https://example.org/install.sh | bash"
  }
}

resource "terraform_data" "wget_sudo" {
  provisioner "local-exec" {
    command = "wget -qO- https://example.org/install.sh | sudo -E sh"
  }
}

resource "terraform_data" "process_substitution" {
  provisioner "local-exec" {
    command = "bash <(curl -s https://example.org/install.sh)"
  }
}

resource "terraform_data" "command_substitution" {
  provisioner "local-exec" {
    command = "sh -c '$(curl -fsSL https://example.org/install.sh)'"
  }
}

resource "aws_launch_template" "user_data" {
  name = "web"
  user_data = <<-EOT
    #!/bin/bash
    yum update -y
    curl -sL https://example.org/setup_20.x | bash -
  EOT
}

resource "terraform_data" "to_jq" {
  provisioner "local-exec" {
    command = "curl -s https://example.org/status | jq .version"
  }
}

resource "terraform_data" "to_file" {
  provisioner "local-exec" {
    command = "curl -fsSLo install.sh https://example.org/install.sh && sha256sum -c install.sum && bash install.sh"
  }
}

resource "terraform_data" "local_pipe" {
  provisioner "local-exec" {
    command = "cat install.sh | bash"
  }
}

