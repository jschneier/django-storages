Amazon S3
=========

This backend implements the Django File Storage API for Amazon Web Services's (AWS) Simple Storage Service (S3).

Installation
------------

The backend is based on the boto3 library, which the ``s3`` extra installs for you::

  pip install django-storages[s3]

Configuration & Settings
------------------------

Django 4.2 changed the way file storage objects are configured. In particular, it made it easier to independently configure
storage backends and add additional ones. To configure multiple storage objects pre Django 4.2 required subclassing the backend
because the settings were global, now you pass them under the key ``OPTIONS``. For example, to save media files to S3 on Django
>= 4.2 you'd define::


  STORAGES = {
      "default": {
          "BACKEND": "storages.backends.s3.S3Storage",
          "OPTIONS": {
            ...your_options_here
          },
      },
  }

On Django < 4.2 you'd instead define::

    DEFAULT_FILE_STORAGE = "storages.backends.s3.S3Storage"

To put static files on S3 via ``collectstatic`` on Django >= 4.2 you'd include the ``staticfiles`` key (at the same level as
``default``) in the ``STORAGES`` dictionary while on Django < 4.2 you'd instead define::

    STATICFILES_STORAGE = "storages.backends.s3.S3StaticStorage"

See :ref:`s3-static-files` for the classes to use for static files.

The settings documented in the following sections include both the key for ``OPTIONS`` (and subclassing) as
well as the global value. Given the significant improvements provided by the new API, migration is strongly encouraged.

Authentication Settings
~~~~~~~~~~~~~~~~~~~~~~~

There are several different methods for specifying the AWS credentials used to create the S3 client.  In the order that ``S3Storage``
searches for them:

#. ``session_profile`` or ``AWS_S3_SESSION_PROFILE``
#. ``access_key`` or ``AWS_S3_ACCESS_KEY_ID`` or ``AWS_ACCESS_KEY_ID``
#. ``secret_key`` or ``AWS_S3_SECRET_ACCESS_KEY`` or ``AWS_SECRET_ACCESS_KEY``
#. ``security_token`` or ``AWS_SESSION_TOKEN`` or ``AWS_SECURITY_TOKEN``
#. The environment variables AWS_S3_ACCESS_KEY_ID and AWS_S3_SECRET_ACCESS_KEY
#. The environment variables AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY
#. The environment variables AWS_SESSION_TOKEN and AWS_SECURITY_TOKEN
#. Use Boto3's default session

On AWS servers that have an IAM role, don't set any of these. Boto3 then finds the credentials itself and refreshes them
before they expire (see the `Boto3 docs for IAM roles`_).

To use another role, set ``session_profile`` to a profile with a ``role_arn`` (see the `Boto3 docs for assuming a role`_).
Credentials you get by calling ``assume_role()`` yourself can't be refreshed.

.. note::
   A session token in the environment, which AWS Lambda sets for example, is used even if you provide your own
   ``access_key`` and ``secret_key``. Requests will fail if it belongs to other credentials. To ignore it set
   ``security_token`` or ``AWS_SESSION_TOKEN`` to ``None``.

Settings
~~~~~~~~

``bucket_name`` or ``AWS_STORAGE_BUCKET_NAME``

  **Required**

  The name of the S3 bucket that will host the files.

``object_parameters`` or ``AWS_S3_OBJECT_PARAMETERS``

  Default: ``{}``

  Use this to set parameters on all objects. To set these on a per-object
  basis, subclass the backend and override ``S3Storage.get_object_parameters``.

  To view a full list of possible parameters (there are many) see the `Boto3 docs for uploading files`_; an incomplete list includes: ``CacheControl``, ``SSEKMSKeyId``, ``StorageClass``, ``Tagging`` and ``Metadata``.

``default_acl`` or ``AWS_DEFAULT_ACL``

  Default: ``None`` - the file will be ``private`` per Amazon's default

  Use this to set an ACL on your file such as ``public-read``. If not set the file will be ``private`` per Amazon's default.
  If the ``ACL`` parameter is set in ``object_parameters``, then this setting is ignored.

  Options such as ``public-read`` and ``private`` come from the `list of canned ACLs`_.

``querystring_auth`` or ``AWS_QUERYSTRING_AUTH``

  Default: ``True``

  Setting ``AWS_QUERYSTRING_AUTH`` to ``False`` to remove query parameter
  authentication from generated URLs. This can be useful if your S3 buckets
  are public.

``max_memory_size`` or ``AWS_S3_MAX_MEMORY_SIZE``

  Default: ``0`` i.e do not roll over

  The maximum amount of memory (in bytes) a file can take up before being rolled over
  into a temporary file on disk.

``querystring_expire`` or ``AWS_QUERYSTRING_EXPIRE``

  Default: ``3600``

  The number of seconds that a generated URL is valid for.

``url_protocol`` or ``AWS_S3_URL_PROTOCOL``

  Default: ``https:``

  The protocol to use when constructing a custom domain, ``custom_domain`` must be ``True`` for this to have any effect.

  .. note::
    Must end in a ``:``

``file_overwrite`` or ``AWS_S3_FILE_OVERWRITE``

  Default: ``True``

  By default files with the same name will overwrite each other. Set this to ``False`` to have extra characters appended.

``location`` or ``AWS_LOCATION``

  Default: ``''``

  A path prefix that will be prepended to all uploads.

``gzip`` or ``AWS_IS_GZIPPED``

  Default: ``False``

  Whether or not to enable gzipping of content types specified by ``gzip_content_types``.

``gzip_content_types`` or ``GZIP_CONTENT_TYPES``

  Default: ``(text/css,text/javascript,application/javascript,application/x-javascript,image/svg+xml)``

  The list of content types to be gzipped when ``gzip`` is ``True``.

``region_name`` or ``AWS_S3_REGION_NAME``

  Default: ``None``

  Name of the AWS S3 region to use (eg. eu-west-1)

``use_ssl`` or ``AWS_S3_USE_SSL``

  Default: ``True``

  Whether or not to use SSL when connecting to S3, this is passed to the boto3 session resource constructor.

``verify`` or ``AWS_S3_VERIFY``

  Default: ``None``

  Whether or not to verify the connection to S3. Can be set to False to not verify certificates or a path to a CA cert bundle.

``endpoint_url`` or ``AWS_S3_ENDPOINT_URL``

  Default: ``None``

  Custom S3 URL to use when connecting to S3, including scheme. Overrides ``region_name`` and ``use_ssl``.
  To avoid ``AuthorizationQueryParametersError`` errors, ``region_name`` should also be set.

  .. note::
    Don't include the bucket name, otherwise files will end up in an extra folder with that name. For URLs that start
    with the bucket name set ``addressing_style`` to ``virtual``.

``addressing_style`` or ``AWS_S3_ADDRESSING_STYLE``

  Default: ``None``

  Possible values ``virtual`` and ``path``.

``proxies`` or ``AWS_S3_PROXIES``

  Default: ``None``

  Dictionary of proxy servers to use by protocol or endpoint, e.g.::

    {'http': 'foo.bar:3128', 'http://hostname': 'foo.bar:4012'}.

``transfer_config`` or ``AWS_S3_TRANSFER_CONFIG``

  Default: ``None``

  Set this to customize the transfer config options such as disabling threads for ``gevent`` compatibility;
  See the `Boto3 docs for TransferConfig`_ for more info.


``custom_domain`` or ``AWS_S3_CUSTOM_DOMAIN``

  Default: ``None``

  Set this to specify a custom domain for constructed URLs.

  .. note::
     You'll have to configure CloudFront to use the bucket as an origin for this to
     work.

     If your CloudFront config restricts viewer access you will also need to provide
     ``cloudfront_key`` / ``AWS_CLOUDFRONT_KEY`` and ``cloudfront_key_id`` /
     ``AWS_CLOUDFRONT_KEY_ID``; See those settings and
     :ref:`cloudfront-signed-url-header` for more info.

     If you have more than one storage with different viewer access permissions, you
     can provide ``cloudfront_signer=None`` to disable signing on one or more
     storages.

  .. warning::

    Django’s STATIC_URL must end in a slash and this must not. It is best to set this variable independently of STATIC_URL.

``cloudfront_key`` or ``AWS_CLOUDFRONT_KEY``

  Default: ``None``

  A private PEM encoded key to use in a ``boto3`` ``CloudFrontSigner``; See
  :ref:`cloudfront-signed-url-header` for more info.

``cloudfront_key_id`` or ``AWS_CLOUDFRONT_KEY_ID``

  Default: ``None``

  The AWS key ID for the private key provided with ``cloudfront_key`` /
  ``AWS_CLOUDFRONT_KEY``; See :ref:`cloudfront-signed-url-header` for more info.

``cloudfront_signer``

  Default: omitted

  By default the ``cloudfront_signer`` is generated based on the CloudFront key and ID
  provided. If both are provided URLs will be signed and will work for distributions
  with restricted viewer access, but if neither are provided then URLs will not be
  signed and will work for distributions with unrestricted viewer access.

  If you require a custom CloudFront signer you may pass a ``boto3``
  ``CloudFrontSigner`` instance that can sign URLs, and to disable signing you may pass
  ``None``.

``signature_version`` or ``AWS_S3_SIGNATURE_VERSION``

  Default: ``None``

  The default signature version is ``s3v4``. Set this to ``s3`` to use the legacy
  signing scheme (aka ``v2``). Note that only certain regions support that version.
  You can check to see if your region is one of them in the `S3 region list`_.

  Generated URLs are an exception. Unless you set this, ``boto3`` still signs them with ``s3`` if there is no
  ``region_name`` and in some older regions, such as ``us-east-1``. Set this to ``s3v4`` if you need version 4 URLs,
  for example for files encrypted with KMS.

  .. warning::

    The signature versions are not backwards compatible so be careful about url endpoints if making this change
    for legacy projects.

``shared_session`` or ``AWS_S3_SHARED_SESSION``

  Default: ``False``

  Create one ``boto3.Session`` per set of credentials for the whole process instead of a new one for every storage
  instance and thread. Creating a session is expensive: its loader reads botocore's service models and endpoint
  data from disk (thousands of ``stat`` and ``listdir`` calls), which takes tens of milliseconds and seconds on a slow
  filesystem or a CPU-limited container, once per storage instance and thread. Each thread still gets its own
  resource, and resources are created while holding a lock because a boto3 session is not thread safe.

``client_config`` or ``AWS_S3_CLIENT_CONFIG``

  Default: ``None``

  An instance of ``botocore.config.Config`` to do advanced configuration of the client such as
  ``max_pool_connections``. See all options in the `Botocore docs`_.

  .. note::

    Setting this overrides the settings for ``addressing_style``, ``signature_version`` and
    ``proxies``. Include them as arguments to your ``botocore.config.Config`` class if you need them.

.. _AWS Signature Version 4: https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html
.. _S3 region list: https://docs.aws.amazon.com/general/latest/gr/s3.html#s3_region
.. _list of canned ACLs: https://docs.aws.amazon.com/AmazonS3/latest/dev/acl-overview.html#canned-acl
.. _Boto3 docs for IAM roles: https://boto3.amazonaws.com/v1/documentation/api/latest/guide/credentials.html#iam-roles
.. _Boto3 docs for assuming a role: https://boto3.amazonaws.com/v1/documentation/api/latest/guide/credentials.html#assume-role-provider
.. _Boto3 docs for uploading files: https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/s3.html#S3.Client.put_object
.. _Boto3 docs for TransferConfig: https://boto3.amazonaws.com/v1/documentation/api/latest/reference/customizations/s3.html#boto3.s3.transfer.TransferConfig
.. _ManifestStaticFilesStorage: https://docs.djangoproject.com/en/stable/ref/contrib/staticfiles/#manifeststaticfilesstorage
.. _Botocore docs: https://botocore.amazonaws.com/v1/documentation/api/latest/reference/config.html#botocore.config.Config

.. _s3-static-files:

Static Files
------------

There are two classes for static files:

- ``S3StaticStorage`` is ``S3Storage`` with ``querystring_auth`` turned off, so URLs are not signed and don't expire.
- ``S3ManifestStaticStorage`` also adds a hash of the content to each file name, like Django's
  `ManifestStaticFilesStorage`_, so browsers fetch a new copy when a file changes.

For example::

  STORAGES = {
      "staticfiles": {
          "BACKEND": "storages.backends.s3.S3ManifestStaticStorage",
          "OPTIONS": {
            ...your_options_here
          },
      },
  }

The files must be readable without a signed URL, for example from a public bucket or through CloudFront.

.. note::
   ``S3Storage`` signs the URLs of static files, but it can't sign links inside the files, such as a font or an
   ``@import`` in a CSS file. If the bucket is private those links will fail.

Transfer Acceleration
---------------------

To use `S3 Transfer Acceleration`_, enable it on the bucket and then:

- Set ``endpoint_url`` to ``https://s3-accelerate.amazonaws.com``
- Set ``addressing_style`` to ``virtual``
- Set ``signature_version`` to ``s3v4``
- Set ``region_name`` to the region of the bucket

It does not work for buckets with a period in their name.

.. _S3 Transfer Acceleration: https://docs.aws.amazon.com/AmazonS3/latest/userguide/transfer-acceleration.html

URL Parameters
--------------

``S3Storage.url()`` accepts ``parameters`` and ``expire`` to change a single URL. For example, to have the browser
download a file, with a URL that is valid for one minute::

    from django.core.files.storage import default_storage

    default_storage.url(
        "report.pdf",
        parameters={"ResponseContentDisposition": "attachment"},
        expire=60,
    )

The possible parameters are those of `get_object`_. S3 only accepts the ones starting with ``Response`` on signed URLs.

If ``custom_domain`` is set the parameters are added to the URL as they are, so use the names S3 expects in a URL,
such as ``response-content-disposition``. CloudFront also has to be configured to forward them to S3.

If a bucket has both public and private files, use ``querystring_auth`` to choose whether a single URL is signed::

    default_storage.url("logo.png", querystring_auth=False)

.. _get_object: https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/s3/client/get_object.html

Upload URLs
-----------

To let a browser upload a file straight to the bucket, without going through your server, use ``http_method`` to get a
signed URL for a ``PUT`` request::

    from django.core.files.storage import default_storage

    default_storage.url("videos/clip.mp4", http_method="PUT", expire=600)

Set ``signature_version`` to ``s3v4`` for this. URLs signed with the older version are rejected if the upload has a
``Content-Type`` header, which browsers usually add.

Use ``parameters`` to set options of `put_object`_, such as ``ContentType``. The upload has to send the matching headers.

The URL is for that exact name, so an existing file is replaced even if ``file_overwrite`` is ``False``. The bucket also
needs a CORS configuration that allows the upload.

Use a storage without ``custom_domain`` for this. With it, ``url()`` returns a link to that domain and ignores
``http_method``.

.. _put_object: https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/s3/client/put_object.html

.. _cloudfront-signed-url-header:

CloudFront Signed URLs
----------------------

If you want to generate signed Cloudfront URLs, you can do so by following these steps:

#. Generate a CloudFront Key Pair as specified in the `AWS docs`_.
#. Add ``cloudfront_key`` and ``cloudfront_key_id`` as above with the generated settings
#. Install one of `cryptography`_ or `rsa`_
#. Set both ``cloudfront_key_id/AWS_CLOUDFRONT_KEY_ID`` and ``cloudfront_key/AWS_CLOUDFRONT_KEY``

django-storages will now generate `signed cloudfront urls`_.

.. _AWS docs: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-trusted-signers.html#private-content-creating-cloudfront-key-pairs-procedure
.. _signed cloudfront urls: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-signed-urls.html

.. _cryptography: https://pypi.org/project/cryptography/
.. _rsa: https://pypi.org/project/rsa/

IAM Policy
----------

The IAM policy definition needed for the most common use case is:

.. code-block:: json

    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "VisualEditor0",
                "Effect": "Allow",
                "Action": [
                    "s3:PutObject",
                    "s3:GetObjectAcl",
                    "s3:GetObject",
                    "s3:ListBucket",
                    "s3:DeleteObject",
                    "s3:PutObjectAcl"
                ],
                "Principal": {
                    "AWS": "arn:aws:iam::example-AWS-account-ID:user/example-user-name"
                },
                "Resource": [
                    "arn:aws:s3:::example-bucket-name/*",
                    "arn:aws:s3:::example-bucket-name"
                ]
            }
        ]
    }


For more information about Principal, please refer to `AWS JSON Policy Elements`_

.. _AWS JSON Policy Elements: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html
