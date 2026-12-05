"""Sorting and searching algorithms used by the portal.

merge_sort  - O(n log n), stable: orders incidents by severity then date.
SearchIndex - hash table (dict) inverted index: O(1) average exact-term lookup,
              plus binary search (bisect) over sorted keys for prefix matching.
"""
import bisect
import re

SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def merge_sort(items, key):
    if len(items) <= 1:
        return items
    mid = len(items) // 2
    left, right = merge_sort(items[:mid], key), merge_sort(items[mid:], key)
    out, i, j = [], 0, 0
    while i < len(left) and j < len(right):
        if key(left[i]) <= key(right[j]):
            out.append(left[i]); i += 1
        else:
            out.append(right[j]); j += 1
    return out + left[i:] + right[j:]


def sort_by_severity(incidents):
    return merge_sort(incidents, key=lambda i: (SEVERITY_RANK.get(i["severity"], 9), i["created"]))


def tokens(text):
    return re.findall(r"[a-z0-9@.\-]+", str(text).lower())


class SearchIndex:
    FIELDS = ("id", "title", "client_name", "organisation", "severity",
              "status", "incident_type", "device", "assigned_to")

    def __init__(self, incidents):
        self.by_id = {i["id"]: i for i in incidents}
        self.table = {}
        for inc in incidents:
            for f in self.FIELDS:
                for t in tokens(inc.get(f, "")):
                    self.table.setdefault(t, set()).add(inc["id"])
        self.keys = sorted(self.table)

    def _lookup(self, term):
        if term in self.table:                       # hash lookup
            return set(self.table[term])
        hits = set()                                 # binary-search prefix scan
        pos = bisect.bisect_left(self.keys, term)
        while pos < len(self.keys) and self.keys[pos].startswith(term):
            hits |= self.table[self.keys[pos]]
            pos += 1
        return hits

    def search(self, query):
        terms = tokens(query)
        if not terms:
            return list(self.by_id.values())
        result = self._lookup(terms[0])
        for t in terms[1:]:
            result &= self._lookup(t)                # AND across words
        return [self.by_id[i] for i in result]