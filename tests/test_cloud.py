from tools.cloud.buckets import (
    DEFAULT_PROVIDERS,
    PROVIDERS,
    _build_probes,
    _classify,
    candidate_names,
    provider_label,
)


def test_all_major_object_storage_providers_are_registered():
    for provider in (
        "aws",
        "gcs",
        "azure",
        "digitalocean",
        "linode",
        "wasabi",
        "backblaze",
        "cloudflare",
        "alibaba",
        "scaleway",
        "ibm",
        "tencent",
        "huawei",
    ):
        assert provider in PROVIDERS
        assert PROVIDERS[provider]["urls"]
    assert set(DEFAULT_PROVIDERS) == set(PROVIDERS)


def test_provider_labels_are_human_readable():
    assert provider_label("aws") == "AWS S3"
    assert provider_label("gcs") == "Google Cloud Storage"
    assert provider_label("unknown") == "unknown"


def test_candidate_names_include_scope_and_environment_variants():
    names = candidate_names("app.example.com")

    assert names[0] == "app"
    assert "example" in names
    assert "app-dev" in names
    assert "app-staging" in names
    assert "app-backup" in names
    assert "dev-app" in names
    assert "app-example-com" in names
    # Bucket names must be valid DNS labels.
    assert all(3 <= len(name) <= 63 for name in names)
    assert len(names) == len(set(names))


def test_build_probes_covers_every_provider_for_the_first_name():
    probes = _build_probes("example.com", limit=10_000)
    first = probes[0][0]
    providers = {provider for name, provider, _url in probes if name == first}

    assert first == "example"
    assert providers == set(DEFAULT_PROVIDERS)


def test_build_probes_respects_limit():
    probes = _build_probes("example.com", limit=25)
    assert len(probes) == 25
    assert len({(name, url) for name, _provider, url in probes}) == 25


def test_classifier_recognises_public_s3_listing():
    body = "<ListBucketResult><Contents><Key>a.txt</Key></Contents></ListBucketResult>"
    assert _classify("s3", 200, body, {}) == (True, True)


def test_classifier_recognises_private_s3_bucket():
    body = "<Error><Code>AccessDenied</Code></Error>"
    assert _classify("s3", 403, body, {}) == (True, False)


def test_classifier_ignores_missing_s3_bucket():
    body = "<Error><Code>NoSuchBucket</Code></Error>"
    assert _classify("s3", 404, body, {}) == (False, False)


def test_classifier_handles_gcs_and_azure():
    listing = "<ListBucketResult><Contents></Contents></ListBucketResult>"
    assert _classify("gcs", 200, listing, {}) == (True, True)
    assert _classify("gcs", 403, "", {}) == (True, False)

    azure_listing = "<EnumerationResults><Blobs></Blobs></EnumerationResults>"
    assert _classify("azure", 200, azure_listing, {}) == (True, True)
    assert _classify("azure", 403, "", {}) == (True, False)


def test_classifier_ignores_wasabi_404_even_with_region_header():
    body = "<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>"
    headers = {"x-amz-bucket-region": "eu-central-1"}
    assert _classify("s3", 404, body, headers) == (False, False)


def test_classifier_ignores_backblaze_generic_auth_rejection():
    body = (
        "<Error><Code>AccessDenied</Code>"
        "<Message>Unauthenticated requests are not allowed for this api</Message></Error>"
    )
    assert _classify("s3", 403, body, {}) == (False, False)


def test_classifier_treats_access_denied_as_private_bucket():
    body = "<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>"
    assert _classify("s3", 403, body, {"x-amz-bucket-region": "us-east-1"}) == (True, False)


def test_candidate_names_accepts_subdomain_labels():
    names = candidate_names("example.com", ["cdn", "static", "api", "bad_label"])
    assert "cdn" in names
    assert "static" in names
    assert "api" in names
    assert "bad_label" not in names


def test_build_probes_uses_extra_names():
    probes = _build_probes("example.com", 10_000, extra_names=["cdn"])
    assert any(name == "cdn" for name, _provider, _url in probes)


def test_candidate_names_include_portmanteau_variants():
    names = candidate_names("acme-business.com")

    assert names[0] == "acme-business"
    assert "acme" in names
    assert "business" in names
    assert "acmebusiness" in names
    assert "businessacme" in names
    assert "acmness" in names  # head of "acme" + tail of "business"
    # Decorations are generated for the blended names too.
    assert "acmebusiness-dev" in names
    assert "dev-acmebusiness" in names
    assert len(names) == len(set(names))
