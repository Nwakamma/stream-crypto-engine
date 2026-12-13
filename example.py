import inspect
import sys
from pathlib import Path

magic_ = None

if sys.platform == 'win32':
    import magic

    # All non-private names exported on magic
    print("All attributes:", [name for name in dir(magic) if not name.startswith("_")])

    # Only functions (not classes like Magic or modules)
    funcs = [name for name, obj in inspect.getmembers(magic, inspect.isfunction)]
    print("Functions:", funcs)

    # Methods on the Magic class itself
    magic_methods = [name for name, obj in inspect.getmembers(magic.Magic, predicate=inspect.isroutine) if
                     not name.startswith("_")]
    print("Magic class methods:", magic_methods)
    print(f"Magic: {magic.__name__}, Platform: {sys.platform}")
    #from magic import Magic
    #magic_ = magic.Magic if magic.Magic else None
elif sys.platform == 'darwin':
    from magic import Magic

def detect_file_type(sample_bytes: bytes) -> str:
    """
    Inspects the first few bytes (magic numbers) to determine file type/MIME.
    Does not rely on file extensions.
    """
    if magic_ is None:
        return 'application/octet-stream'
    mime = magic_(mime=True)
    detected_type = mime.from_buffer(sample_bytes)
    return detected_type or "application/octet-stream"

print(f"Detected file type: {detect_file_type(sample_bytes=Path("pyproject.toml").read_bytes())}")