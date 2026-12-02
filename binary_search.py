"""Binary search over a sorted sequence.

Binary search repeatedly halves the search interval, so a lookup costs
O(log n) comparisons and O(1) extra space.

Run this file directly for a small demonstration:

    python3 binary_search.py
"""

from __future__ import annotations

from collections.abc import Sequence


def binary_search(items: Sequence[int], target: int) -> int:
    """Return the index of ``target`` in the sorted sequence ``items``.

    Args:
        items: A sequence sorted in ascending order.
        target: The value to look for.

    Returns:
        The index of ``target``, or ``-1`` if it is not present.

    Raises:
        TypeError: If ``target`` cannot be compared with the elements of ``items``.

    Examples:
        >>> binary_search([1, 3, 5, 7, 9], 7)
        3
        >>> binary_search([1, 3, 5, 7, 9], 4)
        -1
        >>> binary_search([], 4)
        -1
    """
    low = 0
    high = len(items) - 1

    while low <= high:
        # (low + high) // 2 can overflow in languages with fixed-size ints;
        # this form stays safe if the code is ever ported.
        mid = low + (high - low) // 2
        value = items[mid]

        if value == target:
            return mid
        if value < target:
            low = mid + 1
        else:
            high = mid - 1

    return -1


def binary_search_bisect(items: Sequence[int], target: int) -> int:
    """Same contract as :func:`binary_search`, built on :mod:`bisect`.

    Handy as a sanity check in tests and usually faster than pure Python.
    """
    from bisect import bisect_left

    index = bisect_left(items, target)
    if index < len(items) and items[index] == target:
        return index
    return -1


def _demo() -> None:
    data = [2, 5, 8, 12, 16, 23, 38, 56, 72, 91]
    print("data:        ", data)

    for target in (23, 2, 91, 7):
        index = binary_search(data, target)
        found = f"index {index}" if index != -1 else "not found"
        print(f"search {target:>3}: {found}")

    # Compare against a brute-force scan on a few generated lists.
    for size in (0, 1, 10, 1000):
        values = sorted(set(range(size * 3)))[:size]
        for target in [-1, 0, size, size * 3]:
            expected = values.index(target) if target in values else -1
            assert binary_search(values, target) == expected
            assert binary_search_bisect(values, target) == expected
    print("self-check passed")


if __name__ == "__main__":
    _demo()
