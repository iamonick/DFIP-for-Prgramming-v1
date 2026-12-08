"""Sorting and searching algorithms used by the DFIP.

merge_sort
    O(n log n) and stable. Used to order incidents by severity, then date.
SearchIndex
    A hash table (dict) inverted index giving O(1) average exact-term
    lookups, plus a binary search (bisect) over the sorted keys so that
    partial words (prefixes) can be matched.
"""
import bisect
import re

SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def merge_sort(items, key):
    """Return a new list of ``items`` sorted by ``key`` using merge sort."""
    if len(items) <= 1:
        return items
    middle = len(items) // 2
    left = merge_sort(items[:middle], key)
    right = merge_sort(items[middle:], key)
    merged, i, j = [], 0, 0
    while i < len(left) and j < len(right):
        if key(left[i]) <= key(right[j]):
            merged.append(left[i])
            i += 1
        else:
            merged.append(right[j])
            j += 1
    return merged + left[i:] + right[j:]


def sort_by_severity(incidents):
    """Sort incidents Critical to Low, oldest first within a severity."""
    return merge_sort(
        incidents,
        key=lambda inc: (SEVERITY_RANK.get(inc["severity"], 9),
                         inc["created"]))


def tokens(text):
    """Split text into lower-case search words."""
    return re.findall(r"[a-z0-9@.\-]+", str(text).lower())


class SearchIndex:
    """Searchable index of incidents.

    Every word from the searchable fields is mapped to the set of
    incident ids that contain it.
    """

    FIELDS = ("id", "title", "client_name", "organisation", "severity",
              "status", "incident_type", "device", "assigned_to")

    def __init__(self, incidents):
        """Build the hash table and the sorted key list."""
        self.by_id = {inc["id"]: inc for inc in incidents}
        self.table = {}
        for inc in incidents:
            for field in self.FIELDS:
                for word in tokens(inc.get(field, "")):
                    self.table.setdefault(word, set()).add(inc["id"])
        self.keys = sorted(self.table)

    def _lookup(self, term):
        """Return ids matching one term: exact match, then prefix match."""
        if term in self.table:
            return set(self.table[term])
        hits = set()
        position = bisect.bisect_left(self.keys, term)
        while (position < len(self.keys)
               and self.keys[position].startswith(term)):
            hits |= self.table[self.keys[position]]
            position += 1
        return hits

    def search(self, query):
        """Return incidents matching every word in ``query``.

        An empty query returns all incidents.
        """
        terms = tokens(query)
        if not terms:
            return list(self.by_id.values())
        result = self._lookup(terms[0])
        for term in terms[1:]:
            result &= self._lookup(term)
        return [self.by_id[inc_id] for inc_id in result]
