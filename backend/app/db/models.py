from datetime import datetime
from typing import Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    Float,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.db.session import Base


class Client(Base):
    __tablename__ = "clients"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    slug: Mapped[str] = mapped_column(Text, unique=True, nullable=False)
    display_name: Mapped[str] = mapped_column(Text, nullable=False)
    language: Mapped[str] = mapped_column(Text, nullable=False)
    repo_url: Mapped[str] = mapped_column(Text, nullable=False)
    dependency_manager: Mapped[str] = mapped_column(Text, nullable=False)
    automated_pipeline: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default="true"
    )


class Release(Base):
    __tablename__ = "releases"
    __table_args__ = (
        UniqueConstraint("client_id", "version_tag", name="uq_releases_client_version"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    client_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("clients.id"), nullable=False
    )
    version_tag: Mapped[str] = mapped_column(Text, nullable=False)
    commit_sha: Mapped[str] = mapped_column(Text, nullable=False)
    released_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    discovered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    is_latest_known: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )

    client: Mapped["Client"] = relationship(back_populates="releases")
    scans: Mapped[list["Scan"]] = relationship(back_populates="release")


Client.releases = relationship("Release", back_populates="client")


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    release_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("releases.id"), nullable=False
    )
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(
        Text, nullable=False, default="pending", server_default="'pending'"
    )
    failure_reason: Mapped[Optional[str]] = mapped_column(Text)
    syft_version: Mapped[Optional[str]] = mapped_column(Text)
    osv_scanner_version: Mapped[Optional[str]] = mapped_column(Text)
    osv_db_snapshot_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    taxonomy_version: Mapped[Optional[str]] = mapped_column(Text)
    risk_model_version: Mapped[Optional[str]] = mapped_column(Text)
    config_json: Mapped[Optional[dict]] = mapped_column(JSONB)

    release: Mapped["Release"] = relationship(back_populates="scans")


class Sbom(Base):
    __tablename__ = "sboms"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(Integer, ForeignKey("scans.id"), nullable=False)
    format: Mapped[str] = mapped_column(
        Text, nullable=False, default="cyclonedx", server_default="'cyclonedx'"
    )
    content_hash: Mapped[str] = mapped_column(Text, nullable=False)
    raw_sbom: Mapped[dict] = mapped_column(JSONB, nullable=False)


class Dependency(Base):
    __tablename__ = "dependencies"
    __table_args__ = (
        UniqueConstraint("ecosystem", "package_name", name="uq_dependencies_eco_pkg"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ecosystem: Mapped[str] = mapped_column(Text, nullable=False)
    package_name: Mapped[str] = mapped_column(Text, nullable=False)
    purl_base: Mapped[Optional[str]] = mapped_column(Text)


class DependencyVersion(Base):
    __tablename__ = "dependency_versions"
    __table_args__ = (
        UniqueConstraint("dependency_id", "version", name="uq_dep_versions_dep_version"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dependency_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("dependencies.id"), nullable=False
    )
    version: Mapped[str] = mapped_column(Text, nullable=False)


class ReleaseDependency(Base):
    __tablename__ = "release_dependencies"
    __table_args__ = (
        UniqueConstraint("scan_id", "dependency_version_id", name="uq_rel_deps_scan_depver"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(Integer, ForeignKey("scans.id"), nullable=False)
    dependency_version_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("dependency_versions.id"), nullable=False
    )
    is_direct: Mapped[bool] = mapped_column(Boolean, nullable=False)
    depth: Mapped[int] = mapped_column(Integer, nullable=False)


class FunctionalRole(Base):
    __tablename__ = "functional_roles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    slug: Mapped[str] = mapped_column(Text, unique=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)


class DependencyRoleAssignment(Base):
    __tablename__ = "dependency_role_assignments"
    __table_args__ = (
        UniqueConstraint(
            "scan_id",
            "dependency_version_id",
            "functional_role_id",
            name="uq_dep_role_scan_depver_role",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(Integer, ForeignKey("scans.id"), nullable=False)
    dependency_version_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("dependency_versions.id"), nullable=False
    )
    functional_role_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("functional_roles.id"), nullable=False
    )
    method: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[Optional[float]] = mapped_column(Float)
    structural_exposure: Mapped[Optional[float]] = mapped_column(Float)


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    osv_id: Mapped[str] = mapped_column(Text, unique=True, nullable=False)
    cve_id: Mapped[Optional[str]] = mapped_column(Text)
    summary: Mapped[Optional[str]] = mapped_column(Text)
    cvss_score: Mapped[Optional[float]] = mapped_column(Float)
    epss_score: Mapped[Optional[float]] = mapped_column(Float)
    is_kev: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    published_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    source_json: Mapped[dict] = mapped_column(JSONB, nullable=False)


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint(
            "scan_id",
            "dependency_version_id",
            "vulnerability_id",
            name="uq_findings_scan_depver_vuln",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(Integer, ForeignKey("scans.id"), nullable=False)
    dependency_version_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("dependency_versions.id"), nullable=False
    )
    vulnerability_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("vulnerabilities.id"), nullable=False
    )


class RiskScore(Base):
    __tablename__ = "risk_scores"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("findings.id"), unique=True, nullable=False
    )
    base_severity_component: Mapped[float] = mapped_column(Float, nullable=False)
    exploitability_component: Mapped[float] = mapped_column(Float, nullable=False)
    role_multiplier: Mapped[float] = mapped_column(Float, nullable=False)
    exposure_multiplier: Mapped[float] = mapped_column(Float, nullable=False)
    final_score: Mapped[float] = mapped_column(Float, nullable=False)
    computed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class Evidence(Base):
    __tablename__ = "evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    risk_score_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("risk_scores.id"), nullable=False
    )
    evidence_type: Mapped[str] = mapped_column(Text, nullable=False)
    content: Mapped[dict] = mapped_column(JSONB, nullable=False)


class AiExplanation(Base):
    """A language-model note about one finding, kept with what it was given.

    Only ``status == 'accepted'`` notes are shown as explanations. Rejected or
    failed attempts are kept for audit. This table never feeds back into any
    score.
    """

    __tablename__ = "ai_explanations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("scans.id"), nullable=False, index=True
    )
    finding_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("findings.id"), nullable=False
    )
    status: Mapped[str] = mapped_column(Text, nullable=False)
    summary: Mapped[Optional[str]] = mapped_column(Text)
    cited_fact_ids: Mapped[list] = mapped_column(JSONB, nullable=False)
    facts: Mapped[list] = mapped_column(JSONB, nullable=False)
    rejection_reason: Mapped[Optional[str]] = mapped_column(Text)
    model: Mapped[str] = mapped_column(Text, nullable=False)
    prompt_version: Mapped[str] = mapped_column(Text, nullable=False)
    input_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    raw_response: Mapped[Optional[dict]] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class LibraryFunctionLabel(Base):
    """A person's label for what a library does (functional taxonomy).

    Overrides the curated list and the name rules in
    ``app/taxonomy/functional.py``. ``method`` is ``manual`` (typed by a
    person) or ``approved-suggestion`` (an AI suggestion a person approved).
    Keyed by package, not by version: what a library does does not change
    between its versions.
    """

    __tablename__ = "library_function_labels"
    __table_args__ = (
        UniqueConstraint("ecosystem", "package_name", name="uq_lib_function_labels_pkg"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ecosystem: Mapped[str] = mapped_column(Text, nullable=False)
    package_name: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(Text, nullable=False)
    method: Mapped[str] = mapped_column(Text, nullable=False)
    note: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class LibraryFunctionSuggestion(Base):
    """An AI suggestion for a library's function: never used until approved."""

    __tablename__ = "library_function_suggestions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ecosystem: Mapped[str] = mapped_column(Text, nullable=False)
    package_name: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(Text, nullable=False)
    reason: Mapped[Optional[str]] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text, nullable=False)  # pending | approved | rejected
    model: Mapped[str] = mapped_column(Text, nullable=False)
    scan_id: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey("scans.id"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
