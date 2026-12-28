Name: harbour-eon-connect
Summary: Encrypted EON-DE desktop synchronization settings plugin for Sailfish OS
Version: 0.10.0
Release: 1
License: MIT
URL: https://github.com/Alkansius/Eon-Shell
Requires: sailfishsilica-qt5 >= 0.10.9
Requires: jolla-settings

%description
Native Sailfish OS 5.x System Settings integration for EON Connect ("Мій комп'ютер").
Appears cleanly inside Settings -> Connectivity -> Мій комп'ютер (no launcher icon).
Provides encrypted LAN & Wi-Fi Hotspot Bridge synchronization with EON-DE: live
Lipstick notification forwarding, oFono call forwarding, one-tap Wi-Fi Hotspot bridge
for working away from Wi-Fi, wireless SFTP storage mounting, shared clipboard, file
transfer, and EON Music / system volume remote control.

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}%{_bindir}
mkdir -p %{buildroot}%{_datadir}/jolla-settings/entries
mkdir -p %{buildroot}%{_datadir}/jolla-settings/pages/eon-connect
mkdir -p %{buildroot}%{_datadir}/icons/hicolor/scalable/apps
mkdir -p %{buildroot}%{_datadir}/themes/sailfish-default/silica/z1.0/icons-monochrome
mkdir -p %{buildroot}%{_datadir}/themes/sailfish-default/silica/z1.25/icons-monochrome
mkdir -p %{buildroot}%{_datadir}/themes/sailfish-default/silica/z1.5/icons-monochrome
mkdir -p %{buildroot}%{_datadir}/themes/sailfish-default/silica/z1.75/icons-monochrome
mkdir -p %{buildroot}%{_datadir}/themes/sailfish-default/silica/z2.0/icons-monochrome
mkdir -p %{buildroot}%{_datadir}/themes/sailfish-default/meegotouch/z1.0/icons
mkdir -p %{buildroot}%{_datadir}/themes/sailfish-default/meegotouch/z1.25/icons
mkdir -p %{buildroot}%{_datadir}/themes/sailfish-default/meegotouch/z1.5/icons
mkdir -p %{buildroot}%{_datadir}/themes/sailfish-default/meegotouch/z1.75/icons
mkdir -p %{buildroot}%{_datadir}/themes/sailfish-default/meegotouch/z2.0/icons
mkdir -p %{buildroot}%{_userunitdir}/user-session.target.wants

install -m 0755 %{_sourcedir}/eon-connect-sailfish %{buildroot}%{_bindir}/eon-connect-sailfish
install -m 0644 %{_sourcedir}/settings/eon-connect.json %{buildroot}%{_datadir}/jolla-settings/entries/eon-connect.json
install -m 0644 %{_sourcedir}/qml/pages/MainPage.qml %{buildroot}%{_datadir}/jolla-settings/pages/eon-connect/MainPage.qml
install -m 0644 %{_sourcedir}/qml/pages/DevicePage.qml %{buildroot}%{_datadir}/jolla-settings/pages/eon-connect/DevicePage.qml
install -m 0644 %{_sourcedir}/icons/scalable/icon-m-eon-connect.svg %{buildroot}%{_datadir}/jolla-settings/pages/eon-connect/eon-connect.svg
install -m 0644 %{_sourcedir}/icons/scalable/harbour-eon-connect.svg %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/eon-connect.svg

# Sailfish OS 4/5 native Silica theme icons (image://theme/icon-m-eon-connect)
install -m 0644 %{_sourcedir}/icons/z1.0/icon-m-eon-connect.png %{buildroot}%{_datadir}/themes/sailfish-default/silica/z1.0/icons-monochrome/icon-m-eon-connect.png
install -m 0644 %{_sourcedir}/icons/z1.25/icon-m-eon-connect.png %{buildroot}%{_datadir}/themes/sailfish-default/silica/z1.25/icons-monochrome/icon-m-eon-connect.png
install -m 0644 %{_sourcedir}/icons/z1.5/icon-m-eon-connect.png %{buildroot}%{_datadir}/themes/sailfish-default/silica/z1.5/icons-monochrome/icon-m-eon-connect.png
install -m 0644 %{_sourcedir}/icons/z1.75/icon-m-eon-connect.png %{buildroot}%{_datadir}/themes/sailfish-default/silica/z1.75/icons-monochrome/icon-m-eon-connect.png
install -m 0644 %{_sourcedir}/icons/z2.0/icon-m-eon-connect.png %{buildroot}%{_datadir}/themes/sailfish-default/silica/z2.0/icons-monochrome/icon-m-eon-connect.png

# Legacy MeeGoTouch fallback paths
install -m 0644 %{_sourcedir}/icons/z1.0/icon-m-eon-connect.png %{buildroot}%{_datadir}/themes/sailfish-default/meegotouch/z1.0/icons/icon-m-eon-connect.png
install -m 0644 %{_sourcedir}/icons/z1.25/icon-m-eon-connect.png %{buildroot}%{_datadir}/themes/sailfish-default/meegotouch/z1.25/icons/icon-m-eon-connect.png
install -m 0644 %{_sourcedir}/icons/z1.5/icon-m-eon-connect.png %{buildroot}%{_datadir}/themes/sailfish-default/meegotouch/z1.5/icons/icon-m-eon-connect.png
install -m 0644 %{_sourcedir}/icons/z1.75/icon-m-eon-connect.png %{buildroot}%{_datadir}/themes/sailfish-default/meegotouch/z1.75/icons/icon-m-eon-connect.png
install -m 0644 %{_sourcedir}/icons/z2.0/icon-m-eon-connect.png %{buildroot}%{_datadir}/themes/sailfish-default/meegotouch/z2.0/icons/icon-m-eon-connect.png

install -m 0644 %{_sourcedir}/systemd/eon-connect-sailfish.service %{buildroot}%{_userunitdir}/eon-connect-sailfish.service
ln -s ../eon-connect-sailfish.service %{buildroot}%{_userunitdir}/user-session.target.wants/eon-connect-sailfish.service

%post
if getent group privileged >/dev/null 2>&1; then
    chgrp privileged %{_bindir}/eon-connect-sailfish 2>/dev/null || :
    chmod 2755 %{_bindir}/eon-connect-sailfish 2>/dev/null || :
fi
for u in defaultuser nemo; do
    if id "$u" >/dev/null 2>&1; then
        uid="$(id -u "$u")"
        su - "$u" -c "XDG_RUNTIME_DIR=/run/user/${uid} DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/${uid}/dbus/user_bus_socket systemctl --user daemon-reload && XDG_RUNTIME_DIR=/run/user/${uid} DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/${uid}/dbus/user_bus_socket systemctl --user enable --now eon-connect-sailfish.service && XDG_RUNTIME_DIR=/run/user/${uid} DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/${uid}/dbus/user_bus_socket systemctl --user restart eon-connect-sailfish.service" >/dev/null 2>&1 || :
    fi
done

%preun
if [ "$1" -eq 0 ]; then
    for u in defaultuser nemo; do
        if id "$u" >/dev/null 2>&1; then
            uid="$(id -u "$u")"
            su - "$u" -c "XDG_RUNTIME_DIR=/run/user/${uid} DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/${uid}/dbus/user_bus_socket systemctl --user stop eon-connect-sailfish.service" >/dev/null 2>&1 || :
        fi
    done
fi

%files
%defattr(-,root,root,-)
%{_bindir}/eon-connect-sailfish
%{_datadir}/jolla-settings/entries/eon-connect.json
%{_datadir}/jolla-settings/pages/eon-connect/MainPage.qml
%{_datadir}/jolla-settings/pages/eon-connect/DevicePage.qml
%{_datadir}/jolla-settings/pages/eon-connect/eon-connect.svg
%{_datadir}/icons/hicolor/scalable/apps/eon-connect.svg
%{_datadir}/themes/sailfish-default/silica/z1.0/icons-monochrome/icon-m-eon-connect.png
%{_datadir}/themes/sailfish-default/silica/z1.25/icons-monochrome/icon-m-eon-connect.png
%{_datadir}/themes/sailfish-default/silica/z1.5/icons-monochrome/icon-m-eon-connect.png
%{_datadir}/themes/sailfish-default/silica/z1.75/icons-monochrome/icon-m-eon-connect.png
%{_datadir}/themes/sailfish-default/silica/z2.0/icons-monochrome/icon-m-eon-connect.png
%{_datadir}/themes/sailfish-default/meegotouch/z1.0/icons/icon-m-eon-connect.png
%{_datadir}/themes/sailfish-default/meegotouch/z1.25/icons/icon-m-eon-connect.png
%{_datadir}/themes/sailfish-default/meegotouch/z1.5/icons/icon-m-eon-connect.png
%{_datadir}/themes/sailfish-default/meegotouch/z1.75/icons/icon-m-eon-connect.png
%{_datadir}/themes/sailfish-default/meegotouch/z2.0/icons/icon-m-eon-connect.png
%{_userunitdir}/eon-connect-sailfish.service
%{_userunitdir}/user-session.target.wants/eon-connect-sailfish.service
