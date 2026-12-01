Backblaze B2
============

Backblaze B2 implements an `S3 Compatible API <https://www.backblaze.com/b2/docs/s3_compatible_api.html>`_. To use it as a django-storages backend:

#. Sign up for a `Backblaze B2 account <https://www.backblaze.com/b2/sign-up.html?referrer=nopref>`_, if you have not already done so.
#. Create a public or private bucket. Note that object-level ACLs are not supported by B2 - all objects inherit their bucket's ACLs.
#. Create an `application key <https://www.backblaze.com/b2/docs/application_keys.html>`_. Best practice is to limit access to the bucket you just created.
#. Follow the instructions in the :doc:`Amazon S3 docs <../amazon-S3>` with the following exceptions:

   * Set ``region_name`` to your Backblaze B2 region, for example, ``us-west-004``
   * Set ``endpoint_url`` to ``https://s3.${AWS_S3_REGION_NAME}.backblazeb2.com``
   * Set the values of ``access_key`` and ``secret_key`` to the application key id and application key you created in step 2.
   * For ``boto3 >= 1.35.99``, set ``client_config`` (or ``AWS_S3_CLIENT_CONFIG``) to a ``botocore.config.Config`` instance with ``request_checksum_calculation="when_required"`` and ``response_checksum_validation="when_required"`` to avoid ``Unsupported header 'x-amz-sdk-checksum-algorithm'`` errors during uploads.

.. code-block:: python

   from botocore.config import Config

   STORAGES = {
       "default": {
           "BACKEND": "storages.backends.s3.S3Storage",
           "OPTIONS": {
               "bucket_name": "<BUCKET_NAME>",
               "region_name": "<REGION_NAME>",
               "endpoint_url": "https://s3.<REGION_NAME>.backblazeb2.com",
               "access_key": "<KEY_ID>",
               "secret_key": "<APPLICATION_KEY>",
               "client_config": Config(
                   request_checksum_calculation="when_required",
                   response_checksum_validation="when_required",
               ),
           },
       },
   }

.. note::
   Setting ``client_config`` overrides ``addressing_style``, ``signature_version``, and ``proxies``. Pass those options directly to ``botocore.config.Config`` if you need them.
