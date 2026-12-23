#!/bin/bash
# DB_PASSWORD=<YOUR_PASSWORD> is no longer needed here.
export DB_PASSWORD="$(aws secretsmanager get-secret-value --secret-id app --query SecretString --output text)"
export API_TOKEN="${api_token}"
mysql --port 3306 -P 3306 -u admin -p"$DB_PASSWORD" -e "select 1"
mysql -u admin -p$DB_PASSWORD -e "select 1"
