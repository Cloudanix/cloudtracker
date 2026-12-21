"""Where Athena query results are written, and what cleanup deletes."""

import unittest
from unittest.mock import MagicMock

import botocore.exceptions

from cloudtracker.cli import delete_query_results
from cloudtracker.datasources.athena import Athena, choose_workgroup, results_location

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


class TestChooseWorkgroup(unittest.TestCase):
    def test_named_workgroup_when_the_role_can_read_it(self):
        athena = MagicMock()

        self.assertEqual(choose_workgroup(athena, "cdxrightsizing-src1"), "cdxrightsizing-src1")
        athena.get_work_group.assert_called_once_with(WorkGroup="cdxrightsizing-src1")

    def test_primary_when_no_workgroup_is_named(self):
        athena = MagicMock()

        self.assertEqual(choose_workgroup(athena, None), "primary")
        self.assertEqual(choose_workgroup(athena, "primary"), "primary")
        athena.get_work_group.assert_not_called()

    def test_primary_when_the_named_workgroup_is_missing(self):
        # A stack rendered before the per-source workgroup existed.
        athena = MagicMock()
        athena.get_work_group.side_effect = botocore.exceptions.ClientError(
            {"Error": {"Code": "InvalidRequestException"}}, "GetWorkGroup"
        )

        self.assertEqual(choose_workgroup(athena, "cdxrightsizing-src1"), "primary")

    def test_primary_when_the_role_may_not_read_the_named_workgroup(self):
        # Older stacks grant Athena on primary only: the lookup is denied, not "missing".
        athena = MagicMock()
        athena.get_work_group.side_effect = botocore.exceptions.ClientError(
            {"Error": {"Code": "AccessDeniedException"}}, "GetWorkGroup"
        )

        self.assertEqual(choose_workgroup(athena, "cdxrightsizing-src1"), "primary")


class TestQueryAthena(unittest.TestCase):
    def test_default_workgroup_and_database_names(self):
        # The role these queries run as is granted Glue access by name, so a rename here needs the
        # same rename in the policy that grants it. The workgroup comes from the caller.
        self.assertEqual(Athena.workgroup, "primary")
        self.assertEqual(Athena.database, "cdxrightsizingdb")

    def test_a_query_carries_the_results_location_its_owner_and_the_workgroup(self):
        athena = Athena.__new__(Athena)  # skip __init__, which talks to AWS
        athena.athena = MagicMock()
        athena.athena.start_query_execution.return_value = {"QueryExecutionId": "q-1"}
        athena.workgroup = "primary"
        athena.result_configuration = {
            "OutputLocation": "s3://results-bucket/cloudtracker/",
            "ExpectedBucketOwner": ACCOUNT,
        }

        self.assertEqual(athena.query_athena("select 1", context=None, do_not_wait=True), "q-1")

        athena.athena.start_query_execution.assert_called_once_with(
            QueryString="select 1",
            ResultConfiguration={"OutputLocation": "s3://results-bucket/cloudtracker/", "ExpectedBucketOwner": ACCOUNT},
            WorkGroup="primary",
        )


class TestDeleteQueryResults(unittest.TestCase):
    def test_deletes_every_page_under_the_prefix_only(self):
        s3 = MagicMock()
        s3.get_paginator.return_value.paginate.return_value = [
            {"Contents": [{"Key": "cloudtracker/a.csv"}, {"Key": "cloudtracker/a.csv.metadata"}]},
            {"Contents": [{"Key": "cloudtracker/b.csv"}]},
            {},
        ]
        s3.delete_objects.return_value = {}

        delete_query_results(s3, "s3://results-bucket/cloudtracker/")

        s3.get_paginator.return_value.paginate.assert_called_once_with(Bucket="results-bucket", Prefix="cloudtracker/")
        deleted = [k["Key"] for call in s3.delete_objects.call_args_list for k in call.kwargs["Delete"]["Objects"]]
        self.assertEqual(deleted, ["cloudtracker/a.csv", "cloudtracker/a.csv.metadata", "cloudtracker/b.csv"])
        # The empty last page must not send a delete with no keys, which S3 rejects.
        self.assertEqual(s3.delete_objects.call_count, 2)

    def test_reports_objects_s3_could_not_delete(self):
        s3 = MagicMock()
        s3.get_paginator.return_value.paginate.return_value = [{"Contents": [{"Key": "cloudtracker/a.csv"}]}]
        s3.delete_objects.return_value = {"Errors": [{"Key": "cloudtracker/a.csv", "Code": "AccessDenied"}]}

        with self.assertLogs(level="ERROR") as logs:
            delete_query_results(s3, "s3://results-bucket/cloudtracker/")

        self.assertIn("Could not delete 1 athena query results", logs.output[0])

    def test_never_empties_a_whole_bucket(self):
        s3 = MagicMock()

        delete_query_results(s3, "s3://results-bucket")

        s3.get_paginator.assert_not_called()
        s3.delete_objects.assert_not_called()


if __name__ == "__main__":
    unittest.main()
