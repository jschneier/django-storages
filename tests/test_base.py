from django.test import TestCase

from storages.backends.azure_storage import AzureStorage
from storages.backends.gcloud import GoogleCloudStorage
from storages.backends.s3 import S3Storage
from storages.backends.sftpstorage import SFTPStorage


class RequiredSettingsTests(TestCase):
    def test_missing_setting_warns(self):
        for storage, options, name in (
            (S3Storage, {"bucket_name": None}, "AWS_STORAGE_BUCKET_NAME"),
            (GoogleCloudStorage, {"bucket_name": None}, "GS_BUCKET_NAME"),
            (AzureStorage, {"azure_container": None}, "AZURE_CONTAINER"),
            (AzureStorage, {"account_name": None}, "AZURE_ACCOUNT_NAME"),
            (SFTPStorage, {"host": None}, "SFTP_STORAGE_HOST"),
        ):
            with self.subTest(name), self.assertWarnsMessage(UserWarning, name):
                storage(**options)
