"""Initial ashmem descriptor state. The Rust driver handles ioctl and mmap."""


def new_area():
    return {"name": b"", "size": 0, "mask": 7, "data": None, "unpinned": []}
