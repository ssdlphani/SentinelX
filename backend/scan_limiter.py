from threading import BoundedSemaphore

scan_slot = BoundedSemaphore(1)


def acquire_scan():
    return scan_slot.acquire(blocking=False)


def release_scan():
    scan_slot.release()