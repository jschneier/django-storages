from django.test import TestCase

from storages.backends.azure_storage import AzureStorage
from storages.backends.gcloud import GoogleCloudStorage
from storages.backends.s3 import S3Storage
from storages.backends.sftpstorage import SFTPStorage


class RequiredSettingsTests(TestCase):
    def test_missing_setting_warns(self):
        for storage, options, name in (
            (S3Storage, {"bucket_name": None}, "AWS_STORAGE_BUCKET_NAME"),
            (GoogleCloudStorage, {}, "GS_BUCKET_NAME"),
            (AzureStorage, {"account_name": "a"}, "AZURE_CONTAINER"),
            (AzureStorage, {"azure_container": "c"}, "AZURE_ACCOUNT_NAME"),
            (SFTPStorage, {}, "SFTP_STORAGE_HOST"),
        ):
            with self.subTest(name), self.assertWarnsMessage(UserWarning, name):
                storage(**options)
