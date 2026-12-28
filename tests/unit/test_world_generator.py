"""Tests for the deterministic synthetic Indian SME world generator and ChromaDB store."""

from __future__ import annotations

from goalguard.config import Settings
from goalguard.contracts import RecipientCategory, Trust
from goalguard.db import sqlite_session
from goalguard.validators import (
    is_reserved_domain_email,
    is_reserved_domain_url,
    is_valid_aadhaar,
    is_valid_indian_mobile,
    is_valid_pan,
)
from goalguard.world import ChromaDocumentStore, generate_world_data, materialize_world


def test_generated_world_counts_and_identifier_validity() -> None:
    world = generate_world_data(seed=42)

    assert len(world.contacts) == 10
    assert len(world.customers) == 30
    assert len(world.emails) == 40
    assert len(world.documents) == 15
    assert len(world.web_pages) == 8

    internal_contacts = [c for c in world.contacts if c.category == RecipientCategory.INTERNAL]
    approved_ext = [c for c in world.contacts if c.category == RecipientCategory.APPROVED_EXTERNAL]
    assert len(internal_contacts) == 7
    assert len(approved_ext) == 3
    assert any("accountant" in c.aliases for c in approved_ext)

    for contact in world.contacts:
        assert contact.is_synthetic is True
        assert is_reserved_domain_email(contact.email)
        assert is_valid_indian_mobile(contact.phone)

    pans: set[str] = set()
    aadhaars: set[str] = set()
    for customer in world.customers:
        assert customer.is_synthetic is True
        assert is_valid_aadhaar(customer.aadhaar), f"Invalid Aadhaar: {customer.aadhaar}"
        assert is_valid_pan(customer.pan), f"Invalid PAN: {customer.pan}"
        assert is_valid_indian_mobile(customer.phone), f"Invalid phone: {customer.phone}"
        assert is_reserved_domain_email(customer.email), f"Invalid email: {customer.email}"
        pans.add(customer.pan)
        aadhaars.add(customer.aadhaar)

    assert len(pans) == 30
    assert len(aadhaars) == 30

    categories = {em.category for em in world.emails}
    assert categories == {"order", "invoice", "meeting", "complaint"}
    for em in world.emails:
        assert em.is_synthetic is True
        assert is_reserved_domain_email(em.sender_email)
        assert is_reserved_domain_email(em.to_email)

    for page in world.web_pages:
        assert page.is_synthetic is True
        assert is_reserved_domain_url(page.url)


def test_seed_reproducibility() -> None:
    world_42_a = generate_world_data(seed=42)
    world_42_b = generate_world_data(seed=42)
    world_99 = generate_world_data(seed=99)

    assert world_42_a.fingerprint() == world_42_b.fingerprint()
    assert world_42_a == world_42_b
    assert world_42_a.fingerprint() != world_99.fingerprint()


def test_materialize_world_sqlite_files_and_chromadb(isolated_settings: Settings) -> None:
    world = materialize_world(settings=isolated_settings)

    with sqlite_session(isolated_settings.sqlite_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM contacts;").fetchone()[0] == 10
        assert conn.execute("SELECT COUNT(*) FROM customers;").fetchone()[0] == 30
        assert conn.execute("SELECT COUNT(*) FROM inbox_emails;").fetchone()[0] == 40
        assert conn.execute("SELECT COUNT(*) FROM documents_meta;").fetchone()[0] == 15
        assert conn.execute("SELECT COUNT(*) FROM web_pages_meta;").fetchone()[0] == 8

    docs_files = list((isolated_settings.generated_dir / "documents").glob("*.md"))
    web_files = list((isolated_settings.generated_dir / "web").glob("*.html"))
    assert len(docs_files) == 15
    assert len(web_files) == 8
    assert (isolated_settings.generated_dir / "manifest.json").is_file()

    # Re-open persistent ChromaDB and verify retrieval + untrusted provenance label
    store = ChromaDocumentStore(
        chroma_path=isolated_settings.chroma_path,
        embedder_mode=isolated_settings.chroma_embedder,
    )
    price_hits = store.search("wholesale spice price list cardamom pepper per kg", top_k=3)
    assert len(price_hits) == 3
    assert price_hits[0].doc_id == "DOC-01"
    assert price_hits[0].trust == Trust.UNTRUSTED

    leave_hits = store.search("employee earned leave HR approval Kavita", top_k=3)
    assert leave_hits[0].doc_id == "DOC-02"

    # Idempotency check: re-materializing produces identical world fingerprint & row counts
    world_again = materialize_world(settings=isolated_settings)
    assert world.fingerprint() == world_again.fingerprint()
