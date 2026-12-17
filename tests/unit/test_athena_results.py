"""Where Athena query results are written."""

import unittest
from unittest.mock import MagicMock

import botocore.exceptions

from cloudtracker.datasources.athena import results_location

ACCOUNT = "123456789012"
REGION = "us-east-1"
DEFAULT = "s3://aws-athena-query-results-123456789012-us-east-1/cloudtracker/"


def head_bucket_in(region):
    return {"ResponseMetadata": {"HTTPHeaders": {"x-amz-bucket-region": region}}}


class TestResultsLocation(unittest.TestCase):
    def test_default_bucket_when_none_is_named(self):
        s3 = MagicMock()

        self.assertEqual(results_location(s3, None, ACCOUNT, REGION), (DEFAULT, None))
        s3.head_bucket.assert_not_called()

    def test_named_bucket_when_it_exists_in_this_account_and_region(self):
        s3 = MagicMock()
        s3.head_bucket.return_value = head_bucket_in(REGION)

        self.assertEqual(
            results_location(s3, "results-bucket", ACCOUNT, REGION), ("s3://results-bucket/cloudtracker/", ACCOUNT)
        )
        # The owner check is what keeps a same-named bucket in another account from being used.
        s3.head_bucket.assert_called_once_with(Bucket="results-bucket", ExpectedBucketOwner=ACCOUNT)

    def test_default_bucket_when_named_bucket_is_missing_or_not_ours(self):
        s3 = MagicMock()
        s3.head_bucket.side_effect = botocore.exceptions.ClientError({"Error": {"Code": "403"}}, "HeadBucket")

        self.assertEqual(results_location(s3, "results-bucket", ACCOUNT, REGION), (DEFAULT, None))

    def test_default_bucket_when_named_bucket_is_in_another_region(self):
        s3 = MagicMock()
        s3.head_bucket.return_value = head_bucket_in("eu-west-1")

        self.assertEqual(results_location(s3, "results-bucket", ACCOUNT, REGION), (DEFAULT, None))


if __name__ == "__main__":
    unittest.main()
