from pathlib import Path
from stream_crypto_engine import ZeroDiskFileCipher



if __name__ == "__main__":
  ciper = ZeroDiskFileCipher()
  print(
      "Detected file type:"
      f" {ciper.detect_file_type(sample_bytes=Path("app.py").read_bytes())}"
  )