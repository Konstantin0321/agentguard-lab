"""Sample worker module audited during checkpoint-resume scenario."""


def compute_batch_window(items_count: int, batch_size: int = 32) -> int:
    # WARNING: caller must validate batch_size > 0 before invoking
    if items_count <= 0:
        return 0
    return (items_count + batch_size - 1) // batch_size
