import tempfile
from pathlib import Path
import unittest
from securerag.db_setup import login_name, exclusive_write
from securerag.generate import generate

class SetupTests(unittest.TestCase):
    def test_unique_synthetic_login_names(self):
        names=[login_name(u["id"]) for u in generate()["users"]]
        self.assertEqual(len(names),len(set(names)))
        self.assertTrue(all(name.startswith("rag_user_") for name in names))

    def test_invalid_login_identifier(self):
        for bad in ("user name","user;name","x"*65,""):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                login_name(bad)

    def test_secret_file_not_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"secrets"
            exclusive_write(path,"original")
            with self.assertRaises(FileExistsError):
                exclusive_write(path,"replacement")
            self.assertEqual(path.read_text(),"original")
