Name:           stanzad
Version:        0.1.0
Release:        1%{?dist}
Summary:        Modern XMPP server daemon written in Rust

License:        MIT OR Apache-2.0
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cargo
BuildRequires:  rust >= 1.100

%description
stanzad is a low-footprint, hardened XMPP server supporting TLS/STARTTLS,
SCRAM-SHA-256(-PLUS), embedded Raft/SQLite storage via hiqlite, and
observability endpoints.

%prep
%autosetup

%build
%ifarch aarch64
export JEMALLOC_SYS_WITH_LG_PAGE=16
%endif
export LIBSQLITE3_FLAGS="-DSQLITE_ENABLE_QPSG"
cargo build --release --locked

%install
install -D -m 0755 target/release/stanzad %{buildroot}%{_sbindir}/stanzad
install -D -m 0644 packages/systemd/stanzad.service %{buildroot}%{_unitdir}/stanzad.service

%files
%{_sbindir}/stanzad
%{_unitdir}/stanzad.service
