Name:           stanzad
Version:        0.1.0
Release:        1%{?dist}
Summary:        Modern XMPP server daemon written in Rust

License:        BSD-2-Clause
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cargo
BuildRequires:  rust >= 1.100
BuildRequires:  systemd-rpm-macros
Requires(pre):  shadow-utils
%{?systemd_requires}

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
install -D -m 0640 packages/stanzad.toml %{buildroot}%{_sysconfdir}/stanzad/stanzad.toml
install -d -m 0750 %{buildroot}%{_sharedstatedir}/stanzad

%pre
getent group stanzad >/dev/null || groupadd -r stanzad
getent passwd stanzad >/dev/null || \
    useradd -r -g stanzad -d %{_sharedstatedir}/stanzad -s /sbin/nologin \
    -c "stanzad XMPP server" stanzad
exit 0

%post
%systemd_post stanzad.service

%preun
%systemd_preun stanzad.service

%postun
%systemd_postun_with_restart stanzad.service

%files
%{_sbindir}/stanzad
%{_unitdir}/stanzad.service
%dir %attr(0750,stanzad,stanzad) %{_sysconfdir}/stanzad
%config(noreplace) %attr(0640,stanzad,stanzad) %{_sysconfdir}/stanzad/stanzad.toml
%dir %attr(0750,stanzad,stanzad) %{_sharedstatedir}/stanzad
%ghost %dir %attr(0700,stanzad,stanzad) /run/stanzad
