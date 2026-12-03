"""The "Download size" line must describe the files about to be downloaded.

Run from the project root:  python -m unittest discover tests
"""

import unittest

import download

A = "https://cdn.example.com/2024/a.mp4"
B = "https://cdn.example.com/2024/b.mp4"
ALREADY_DOWNLOADED = "https://cdn.example.com/2019/already-downloaded.mp4"
STREAM = "https://vz-8deb9235-8d6.b-cdn.net/3b0a6081-746b-4cae-a7d1-c0ef73e6d492/playlist.m3u8"


class DownloadSizeCoversOnlyPendingFiles(unittest.TestCase):
    def test_sizes_of_files_not_being_downloaded_are_left_out(self) -> None:
        sizes = {A: 1_000, B: 500, ALREADY_DOWNLOADED: 70_000}

        self.assertEqual(download.pending_size([A, B], sizes), (1_500, 0))

    def test_files_of_unknown_size_are_counted_rather_than_summed(self) -> None:
        sizes = {A: 1_000, B: None, ALREADY_DOWNLOADED: 70_000}

        self.assertEqual(download.pending_size([A, B, STREAM], sizes), (1_000, 2))


if __name__ == "__main__":
    unittest.main()
