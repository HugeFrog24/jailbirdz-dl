"""Bunny.net embed pages are players, not videos.

An embed page only answers with the short-lived token from the member page's
iframe plus the member site as Referer, so it can never be downloaded later.
The scraper has to turn it into the playlist URL at scrape time, or leave the
page pending.

Run from the project root:  python -m unittest discover tests
"""

import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import download
import main

GUID ="3b0a6081-746b-4cae-a7d1-c0ef73e6d492"
EMBED_PAGE = f"https://player.mediadelivery.net/embed/599315/{GUID}"
PLAYLIST = f"https://vz-8deb9235-8d6.b-cdn.net/{GUID}/playlist.m3u8"
SITE_REFERER = "https://www.jailbirdz.com/"

# The player iframe as Playwright's page.content() serialises it.
PAGE_HTML = (
    f'<div class="video"><iframe src="{EMBED_PAGE}'
    "?token=58fde3ab&amp;expires=1796277112&amp;autoplay=false&amp;loop=false"
    '&amp;muted=false&amp;preload=true&amp;responsive=true" loading="lazy" '
    'frameborder="0" allowfullscreen="true"></iframe></div>'
)

# The CDN references a real Bunny embed page carries.
EMBED_HTML = (
    '<meta property="og:image" content="https://vz-8deb9235-8d6.b-cdn.net/'
    f'{GUID}/thumbnail.jpg" />'
    f'<video preload="auto" content-src="{PLAYLIST}" cast-src="{PLAYLIST}">'
    '<track kind="captions" label="EN" srclang="en-auto" '
    f'src="https://vz-8deb9235-8d6.b-cdn.net/{GUID}/captions/en-auto.vtt?v=1" >'
    "</video>"
)


class _FakeBunnyEmbed(BaseHTTPRequestHandler):
    """Answers like Bunny's embed endpoint: token and site Referer, or 403."""

    def do_GET(self) -> None:
        has_token = "token" in parse_qs(urlparse(self.path).query)
        if has_token and self.headers.get("Referer") == SITE_REFERER:
            body, status = EMBED_HTML.encode(), 200
        else:
            body, status = b"<h1>403 Forbidden</h1>", 403
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


class StoredEmbedPagesAreRescraped(unittest.TestCase):
    def test_entry_holding_only_an_embed_page_is_reset_for_rescrape(self) -> None:
        broken = "https://www.jailbirdz.com/pinkcuffs-videos/part-4/"
        healthy = "https://www.jailbirdz.com/pinkcuffs-videos/part-3/"
        video_map = {
            broken: {
                "title": "Part 4",
                "videos": [{"url": EMBED_PAGE}],
                "scraped_at": 1787928973,
            },
            healthy: {
                "title": "Part 3",
                "videos": [{"url": PLAYLIST}],
                "scraped_at": 1787928000,
            },
        }

        previous = Path.cwd()
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)  # save_video_map writes video_map.json into the cwd
            try:
                cleared = main._clear_junk_video_entries(video_map, "jailbirdz")
                self.assertEqual(cleared, 1)
                saved = json.loads(Path("video_map.json").read_text(encoding="utf-8"))
            finally:
                os.chdir(previous)

        self.assertEqual(video_map[broken]["videos"], [])
        self.assertNotIn("scraped_at", video_map[broken])
        self.assertEqual(video_map[healthy]["videos"], [{"url": PLAYLIST}])
        self.assertEqual(video_map[healthy]["scraped_at"], 1787928000)
        self.assertEqual(saved["jailbirdz"][broken]["videos"], [])


class EmbedPagesAreNotDownloaded(unittest.TestCase):
    def test_embed_page_left_in_the_map_is_not_queued_for_download(self) -> None:
        video_map = {
            "https://www.jailbirdz.com/pinkcuffs-videos/part-4/": {
                "videos": [{"url": EMBED_PAGE}],
            },
            "https://www.jailbirdz.com/pinkcuffs-videos/part-3/": {
                "videos": [{"url": PLAYLIST}],
            },
        }

        self.assertEqual(download.collect_urls(video_map), [PLAYLIST])


class EmbedIframeExtraction(unittest.TestCase):
    def test_embed_url_keeps_the_token_bunny_requires(self) -> None:
        self.assertEqual(
            main.extract_bunny_embed_url(PAGE_HTML),
            EMBED_PAGE
            + "?token=58fde3ab&expires=1796277112&autoplay=false&loop=false"
            "&muted=false&preload=true&responsive=true",
        )


class PlaylistResolution(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = HTTPServer(("127.0.0.1", 0), _FakeBunnyEmbed)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        port = cls.server.server_address[1]
        cls.embed_url = f"http://127.0.0.1:{port}/embed/599315/{GUID}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_playlist_url_is_read_from_the_embed_page(self) -> None:
        self.assertEqual(main.extract_bunny_playlist_url(EMBED_HTML), PLAYLIST)

    def test_embed_page_without_a_playlist_yields_nothing(self) -> None:
        self.assertIsNone(main.extract_bunny_playlist_url("<h1>403 Forbidden</h1>"))

    def test_tokened_embed_resolves_to_its_playlist(self) -> None:
        self.assertEqual(
            main.resolve_bunny_embed(
                f"{self.embed_url}?token=58fde3ab&expires=1796277112", SITE_REFERER
            ),
            PLAYLIST,
        )

    def test_refused_embed_resolves_to_nothing(self) -> None:
        self.assertIsNone(main.resolve_bunny_embed(self.embed_url, SITE_REFERER))

    def test_unreachable_embed_resolves_to_nothing(self) -> None:
        # A network error must not escape: it would kill the scraper worker.
        closed = HTTPServer(("127.0.0.1", 0), _FakeBunnyEmbed)
        port = closed.server_address[1]
        closed.server_close()

        self.assertIsNone(
            main.resolve_bunny_embed(
                f"http://127.0.0.1:{port}/embed/599315/{GUID}?token=58fde3ab",
                SITE_REFERER,
            )
        )


if __name__ == "__main__":
    unittest.main()
