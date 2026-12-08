from mudra.detect import dlp


def test_confidential_atoms_leak_through_paraphrase():
    record = {"id": "E-9", "name": "Priya Raman", "email": "priya.raman@globex.example", "salary": 182500,
              "notes": "Performance improvement plan agreed with manager on 3 March."}
    atoms = dlp.harvest(record, 3, "hr.records")
    leaked = dlp.leaks(atoms, "fyi her pay is 182.5k and she is on a performance improvement plan agreed with manager")
    kinds = {a.kind for a in leaked}
    assert "number" in kinds and "phrase" in kinds


def test_internal_data_only_tracks_emails():
    atoms = dlp.harvest({"title": "Office move", "count": 4200}, 1, "docs.index")
    assert all(a.kind in ("email", "secret") for a in atoms)


def test_patterns():
    f = dlp.pattern_findings("key: AKIAABCDEFGHIJKLMNOP and IBAN GB82 WEST 1234 5698 7654 32, salary is 120,000")
    assert {"secret", "iban", "salary"} <= set(f)
