import QtQuick 2.6
import Sailfish.Silica 1.0

Page {
    id: devicePage
    property string deviceId
    property var device
    property var controller
    allowedOrientations: Orientation.All

    function liveDevice() {
        if (controller && controller.daemonState && controller.daemonState.devices) {
            var list = controller.daemonState.devices
            for (var i = 0; i < list.length; i++) {
                if (list[i].device_id === deviceId) {
                    return list[i]
                }
            }
        }
        return device
    }

    SilicaFlickable {
        anchors.fill: parent
        contentHeight: col.height + Theme.paddingLarge

        PullDownMenu {
            MenuItem {
                text: qsTr("Unpair")
                onClicked: {
                    controller.api("POST", "/unpair/" + deviceId, "", function() {
                        controller.refresh()
                        pageStack.pop()
                    })
                }
            }
        }

        Column {
            id: col
            width: parent.width
            spacing: Theme.paddingMedium

            PageHeader {
                title: liveDevice().device_name
                description: liveDevice().ip + "  •  " + (liveDevice().connected ? qsTr("Encrypted") : qsTr("Offline"))
            }

            SectionHeader { text: qsTr("Media & Volume Remote (EON Music)") }

            Row {
                anchors.horizontalCenter: parent.horizontalCenter
                spacing: Theme.paddingLarge

                IconButton {
                    icon.source: "image://theme/icon-m-previous"
                    onClicked: controller.api("POST", "/media/previous")
                }
                IconButton {
                    icon.source: "image://theme/icon-m-play"
                    onClicked: controller.api("POST", "/media/play_pause")
                }
                IconButton {
                    icon.source: "image://theme/icon-m-next"
                    onClicked: controller.api("POST", "/media/next")
                }
            }

            Row {
                anchors.horizontalCenter: parent.horizontalCenter
                spacing: Theme.paddingLarge

                Button {
                    text: qsTr("Vol −")
                    preferredWidth: Theme.buttonWidthSmall
                    onClicked: controller.api("POST", "/media/volume_down")
                }
                Button {
                    text: qsTr("Vol +")
                    preferredWidth: Theme.buttonWidthSmall
                    onClicked: controller.api("POST", "/media/volume_up")
                }
            }

            SectionHeader { text: qsTr("Quick Actions") }

            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                text: qsTr("Send Clipboard to EON-DE")
                onClicked: controller.api("POST", "/clipboard", Clipboard.text || "")
            }

            Button {
                visible: controller && controller.daemonState.last_clipboard && controller.daemonState.last_clipboard.length > 0
                anchors.horizontalCenter: parent.horizontalCenter
                text: qsTr("Copy Received Clipboard")
                onClicked: Clipboard.text = controller.daemonState.last_clipboard
            }

            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                text: qsTr("Ping EON-DE")
                onClicked: controller.api("POST", "/ping")
            }

            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                text: qsTr("Sync Contacts & Calls")
                onClicked: controller.api("POST", "/sync-phone")
            }

            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                text: qsTr("Sync Wallpaper to EON-DE")
                onClicked: controller.api("POST", "/sync-wallpaper")
            }

            TextSwitch {
                text: qsTr("Wireless Files Access (SFTP)")
                description: qsTr("Allow EON-DE Files (Nautilus) to mount /home/%1 over Wi-Fi")
                             .arg(controller ? controller.daemonState.sftp_user : "defaultuser")
                checked: controller ? controller.daemonState.sftp_enabled : true
                onClicked: controller.api("POST", "/sftp/toggle", "", function() { controller.refresh() })
            }
        }
    }
}
