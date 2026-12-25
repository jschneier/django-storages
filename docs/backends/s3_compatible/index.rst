S3 Compatible
=============

Many providers implement the S3 protocol for their storage. To use one, follow the :doc:`Amazon S3 docs <../amazon-S3>`
and set ``endpoint_url``, ``region_name``, ``access_key`` and ``secret_key`` to the values from your provider.

Providers
---------

These providers have their own documentation for connecting to their storage:

- `Alibaba Cloud OSS <https://www.alibabacloud.com/help/en/oss/developer-reference/use-aws-sdks-to-access-oss>`_
- `Backblaze B2 <https://www.backblaze.com/docs/cloud-storage-use-the-aws-sdk-for-python-with-backblaze-b2>`_
- `Cloudflare R2 <https://developers.cloudflare.com/r2/examples/aws/boto3/>`_
- `DigitalOcean Spaces <https://docs.digitalocean.com/products/spaces/reference/aws-sdks/>`_
- `Hetzner Object Storage <https://community.hetzner.com/tutorials/object-storage-django-storages/>`_
- `Linode Object Storage <https://techdocs.akamai.com/cloud-computing/docs/using-the-aws-sdk-for-python-boto3-with-object-storage>`_
- `Neon Object Storage <https://neon.com/docs/storage/s3-compatibility>`_
- `Oracle Cloud <https://docs.oracle.com/en-us/iaas/Content/Object/Tasks/s3compatibleapi_topic-Amazon_S3_Compatibility_API_Support.htm>`_
- `QingStor <https://docsv4.qingcloud.com/user_guide/storage/object_storage/s3/intro/>`_ (in Chinese)
- `Scaleway Object Storage <https://www.scaleway.com/en/docs/tutorials/deploy-saas-application/>`_

To add a provider, open a pull request with a link to its documentation.

Common problems
---------------

- If your provider only supports one kind of address, set ``addressing_style`` to ``path`` or ``virtual``.
- If your provider rejects signed URLs, set ``signature_version`` to ``s3v4``.
- If uploads fail with an error about a checksum, such as ``Unsupported header 'x-amz-sdk-checksum-algorithm'``, your
  provider doesn't support the checksums that newer versions of ``boto3`` add. Turn them off with ``client_config``::

    from botocore.config import Config

    STORAGES = {
        "default": {
            "BACKEND": "storages.backends.s3.S3Storage",
            "OPTIONS": {
                ...
                "client_config": Config(
                    request_checksum_calculation="when_required",
                    response_checksum_validation="when_required",
                    signature_version="s3v4",
                ),
            },
        },
    }

  ``client_config`` overrides ``addressing_style`` and ``signature_version``, so include them there if you need them.
