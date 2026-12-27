from django.test import SimpleTestCase
from django.test import override_settings

from storages.backends.apache_libcloud import LibCloudStorage

PROVIDERS = {
    "default": {
        "type": "libcloud.storage.types.Provider.S3",
        "user": "user",
        "key": "key",
        "bucket": "bucket",
    }
}


class LibCloudStorageTests(SimpleTestCase):
    @override_settings(LIBCLOUD_PROVIDERS=PROVIDERS)
    def test_deprecated(self):
        with self.assertWarnsMessage(
            DeprecationWarning, "LibCloudStorage is deprecated"
        ):
            LibCloudStorage()
