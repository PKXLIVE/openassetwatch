"""Local bundle sources cannot be used to schedule or dispatch network requests."""
import unittest
from unittest.mock import Mock

from pydantic import ValidationError

from app.advisory_feed_registry import FeedSource, load_reviewed_feed_registry
from app.advisory_sync_service import AdvisorySyncError, AdvisorySyncService
from app.advisory_transport import AdvisoryDownloader, DownloadSecurityError


class LocalSourceTests(unittest.TestCase):
    def setUp(self):
        template = load_reviewed_feed_registry().source("openassetwatch-synthetic-signed")
        self.direct = template.model_dump()
        self.local = FeedSource.model_validate(
            dict(self.direct, retrieval_mode="local-only", endpoint=None)
        )

    def test_forbids_remote_endpoint(self):
        with self.assertRaises(ValidationError):
            FeedSource.model_validate(dict(self.direct, retrieval_mode="local-only"))

    def test_local_source_never_resolves_or_downloads(self):
        transport, resolver = Mock(), Mock()
        downloader = AdvisoryDownloader(transport=transport, resolver=resolver)
        for kind in ("manifest", "signature", "payload", "index", "index_signature"):
            with self.assertRaises(DownloadSecurityError):
                downloader.fetch(self.local, kind)
        resolver.assert_not_called()
        self.assertFalse(transport.mock_calls)

    def test_remote_queue_and_dispatch_refused_before_io(self):
        registry, store, downloader = Mock(), Mock(), Mock()
        registry.source.return_value = self.local
        store.get_run.return_value = dict(request_mode="remote-sync", source_id=self.local.source_id)
        service = AdvisorySyncService(registry=registry, store=store, downloader=downloader)
        with self.assertRaises(AdvisorySyncError) as queued:
            service.request_sync(source_id=self.local.source_id, requested_by="test")
        self.assertEqual(queued.exception.code, "local-only")
        with self.assertRaises(AdvisorySyncError) as dispatched:
            service.execute_remote_run("test")
        self.assertEqual(dispatched.exception.code, "local-only")
        store.create_run.assert_not_called()
        store.transition.assert_not_called()
        self.assertFalse(downloader.mock_calls)
        service.request_local_bundle(source_id=self.local.source_id, requested_by="test")
        self.assertEqual(store.create_run.call_args.kwargs["request_mode"], "local-reviewed-bundle")
