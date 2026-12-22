import QtQuick 2.6
import Sailfish.Silica 1.0

Page {
    id: mainPage
    allowedOrientations: Orientation.All

    property bool daemonOnline: false
    property var daemonState: ({
        device_name: "Sailfish OS",
        sftp_enabled: true,
        sftp_user: "defaultuser",
        battery_pct: null,
        charging: false,
        last_clipboard: "",
        hotspot_enabled: false,
        hotspot_ssid: "",
        hotspot_passphrase: "",
        bridge_ip: null,
        bridge_kind: null,
        devices: []
    })

    function api(method, path, body, cb) {
        var xhr = new XMLHttpRequest()
        xhr.open(method, "http://127.0.0.1:17172" + path, true)
        xhr.onreadystatechange = function() {
            if (xhr.readyState === XMLHttpRequest.DONE) {
                if (xhr.status === 200) {
                    daemonOnline = true
                    if (cb) {
                        try { cb(JSON.parse(xhr.responseText)) } catch (e) {}
                    }
                } else if (xhr.status === 0) {
                    daemonOnline = false
                }
            }
        }
        xhr.send(body || "")
    }

    function refresh() {
        api("GET", "/status", "", function(data) {
            daemonState = data
        })
    }

    Timer {
        interval: 2000
        running: Qt.application.active
        repeat: true
        triggeredOnStart: true
        onTriggered: mainPage.refresh()
    }

    Component.onCompleted: mainPage.refresh()

    SilicaFlickable {
        anchors.fill: parent
        contentHeight: column.height + Theme.paddingLarge

        PullDownMenu {
            MenuItem {
                text: qsTr("Scan Wi-Fi")
                onClicked: {
                    mainPage.api("POST", "/scan", "", function() { mainPage.refresh() })
                }
            }
            MenuItem {
                text: mainPage.daemonState.sftp_enabled
                      ? qsTr("Disable Files (SFTP)")
                      : qsTr("Enable Files (SFTP)")
                onClicked: {
                    mainPage.api("POST", "/sftp/toggle", "", function() { mainPage.refresh() })
                }
            }
        }

        Column {
            id: column
            width: parent.width
            spacing: Theme.paddingMedium

            PageHeader {
                title: "Мій комп'ютер"
                description: mainPage.daemonOnline
                             ? (mainPage.daemonState.device_name + "  •  EON Connect")
                             : qsTr("Background service offline")
            }

            Row {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * Theme.horizontalPageMargin
                spacing: Theme.paddingMedium

                Icon {
                    source: "image://theme/icon-m-eon-connect"
                    width: Theme.iconSizeMedium
                    height: Theme.iconSizeMedium
                    color: Theme.primaryColor
                    anchors.verticalCenter: parent.verticalCenter
                }

                Column {
                    width: parent.width - Theme.iconSizeMedium - Theme.paddingMedium
                    anchors.verticalCenter: parent.verticalCenter

                    Label {
                        text: mainPage.daemonOnline
                              ? qsTr("Encrypted LAN Sync Active")
                              : qsTr("Waiting for eon-connect-sailfish")
                        color: mainPage.daemonOnline ? "#37c7c9" : Theme.secondaryHighlightColor
                        font.pixelSize: Theme.fontSizeSmall
                        truncationMode: TruncationMode.Fade
                        width: parent.width
                    }

                    Label {
                        text: qsTr("SFTP Files: %1  •  UDP 17170 / TCP 17171")
                              .arg(mainPage.daemonState.sftp_enabled ? qsTr("On") : qsTr("Off"))
                        color: Theme.secondaryColor
                        font.pixelSize: Theme.fontSizeExtraSmall
                        truncationMode: TruncationMode.Fade
                        width: parent.width
                    }
                }
            }

            SectionHeader {
                text: "Міст Wi-Fi (поза мережею)"
            }

            TextSwitch {
                id: hotspotSwitch
                text: "Роздавати Wi-Fi для ноутбука"
                description: mainPage.daemonState.hotspot_enabled
                             ? ("Точка доступу активна" + (mainPage.daemonState.bridge_ip ? ("  •  " + mainPage.daemonState.bridge_ip) : ""))
                             : "Увімкни, коли поруч немає Wi-Fi — ноутбук підключиться напряму до телефону"
                checked: !!mainPage.daemonState.hotspot_enabled
                automaticCheck: false
                onClicked: {
                    mainPage.api("POST", "/hotspot/toggle", "", function() {
                        mainPage.refresh()
                    })
                }
            }

            Column {
                visible: !!mainPage.daemonState.hotspot_enabled && mainPage.daemonState.hotspot_ssid && mainPage.daemonState.hotspot_ssid.length > 0
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * Theme.horizontalPageMargin
                spacing: Theme.paddingSmall / 2

                Label {
                    text: "Мережа: " + (mainPage.daemonState.hotspot_ssid || "")
                    color: "#37c7c9"
                    font.pixelSize: Theme.fontSizeSmall
                    width: parent.width
                    truncationMode: TruncationMode.Fade
                }

                Label {
                    visible: mainPage.daemonState.hotspot_passphrase && mainPage.daemonState.hotspot_passphrase.length > 0
                    text: "Пароль: " + (mainPage.daemonState.hotspot_passphrase || "")
                    color: Theme.secondaryColor
                    font.pixelSize: Theme.fontSizeExtraSmall
                    width: parent.width
                    truncationMode: TruncationMode.Fade
                }
            }

            Row {
                width: parent.width - 2 * Theme.horizontalPageMargin
                anchors.horizontalCenter: parent.horizontalCenter
                spacing: Theme.paddingSmall

                TextField {
                    id: ipField
                    width: parent.width - connectBtn.width - Theme.paddingSmall
                    placeholderText: qsTr("EON-DE PC IP (e.g. 192.168.1.10)")
                    label: qsTr("Direct Connect")
                    inputMethodHints: Qt.ImhUrlCharactersOnly
                    EnterKey.onClicked: connectBtn.clicked()
                }

                Button {
                    id: connectBtn
                    text: qsTr("Connect")
                    preferredWidth: Theme.buttonWidthExtraSmall
                    anchors.verticalCenter: ipField.verticalCenter
                    onClicked: {
                        if (ipField.text.length > 0) {
                            mainPage.api("POST", "/connect-ip/" + ipField.text.trim(), "", function() {
                                mainPage.refresh()
                            })
                        }
                    }
                }
            }

            SectionHeader {
                text: qsTr("Discovered & Paired PCs")
            }

            Label {
                visible: !mainPage.daemonState.devices || mainPage.daemonState.devices.length === 0
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * Theme.horizontalPageMargin
                wrapMode: Text.Wrap
                color: Theme.secondaryColor
                font.pixelSize: Theme.fontSizeSmall
                text: mainPage.daemonOnline
                      ? qsTr("Searching for EON-DE computers on local Wi-Fi (UDP 17170)...")
                      : qsTr("Start eon-connect-sailfish.service to discover EON-DE computers.")
            }

            Repeater {
                model: mainPage.daemonState.devices || []
                delegate: ListItem {
                    width: parent.width
                    contentHeight: devCol.height + Theme.paddingMedium * 2

                    onClicked: {
                        if (modelData.paired) {
                            pageStack.push(Qt.resolvedUrl("DevicePage.qml"), {
                                deviceId: modelData.device_id,
                                device: modelData,
                                controller: mainPage
                            })
                        } else if (!modelData.pending_pair) {
                            mainPage.api("POST", "/pair/" + modelData.device_id, "", function() {
                                mainPage.refresh()
                            })
                        }
                    }

                    Column {
                        id: devCol
                        x: Theme.horizontalPageMargin
                        width: parent.width - 2 * Theme.horizontalPageMargin
                        anchors.verticalCenter: parent.verticalCenter
                        spacing: Theme.paddingSmall

                        Label {
                            text: modelData.device_name
                            color: highlighted ? Theme.highlightColor : Theme.primaryColor
                            font.pixelSize: Theme.fontSizeMedium
                        }

                        Label {
                            text: modelData.ip + "  •  " + (
                                modelData.pending_pair ? qsTr("PIN: ") + modelData.pin
                                : modelData.connected ? qsTr("Connected")
                                : modelData.paired ? qsTr("Paired (Offline)")
                                : qsTr("Tap to Pair")
                            )
                            color: modelData.connected ? "#37c7c9" : Theme.secondaryColor
                            font.pixelSize: Theme.fontSizeExtraSmall
                        }

                        Row {
                            visible: modelData.pending_pair
                            spacing: Theme.paddingMedium

                            Button {
                                text: qsTr("Accept ") + modelData.pin
                                preferredWidth: Theme.buttonWidthSmall
                                onClicked: mainPage.api("POST", "/accept/" + modelData.device_id, "", function() {
                                    mainPage.refresh()
                                })
                            }
                            Button {
                                text: qsTr("Reject")
                                preferredWidth: Theme.buttonWidthExtraSmall
                                onClicked: mainPage.api("POST", "/reject/" + modelData.device_id, "", function() {
                                    mainPage.refresh()
                                })
                            }
                        }
                    }
                }
            }
        }
    }
}
