import os

from cloudtracker.cli import main

account_id = os.environ["ACCOUNT_ID"]
role_name = os.environ["ROLE_NAME"]
policy_name = os.environ["POLICY_NAME"]

data, account_iam, datasource = main(
    principals=[
        {
            "name": role_name,
            "attachmentName": policy_name,
            "policyArn": f"arn:aws:iam::{account_id}:policy/{policy_name}",
            "arn": f"arn:aws:iam::{account_id}:role/{role_name}",
        }
    ],
    organization_id=os.environ.get("ORGANIZATION_ID"),
    account_id=account_id,
    credentials={
        "type": "assumerole",
        "aws_access_key_id": os.environ["AWS_ACCESS_KEY_ID"],
        "aws_secret_access_key": os.environ["AWS_SECRET_ACCESS_KEY"],
        "session_token": os.environ["AWS_SESSION_TOKEN"],
        "primary_region": os.environ.get("AWS_REGION", "us-east-2"),
    },
    principal_types=["role", "policy"],
    account_iam={},
    datasource=None,
    logging_account=None,
)

print(data)
