import QtQuick 2.6
import Sailfish.Silica 1.0

CoverBackground {
    Column {
        anchors.centerIn: parent
        width: parent.width - 2 * Theme.paddingMedium
        spacing: Theme.paddingSmall

        Label {
            width: parent.width
            horizontalAlignment: Text.AlignHCenter
            text: "EON Connect"
            color: "#37c7c9"
            font.pixelSize: Theme.fontSizeMedium
        }

        Label {
            width: parent.width
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.Wrap
            font.pixelSize: Theme.fontSizeExtraSmall
            color: Theme.secondaryColor
            text: {
                var list = appRoot.daemonState.devices || []
                for (var i = 0; i < list.length; i++) {
                    if (list[i].connected) return list[i].device_name
                }
                return qsTr("Searching...")
            }
        }
    }

    CoverActionList {
        CoverAction {
            iconSource: "image://theme/icon-cover-play"
            onTriggered: appRoot.api("POST", "/media/play_pause")
        }
        CoverAction {
            iconSource: "image://theme/icon-cover-refresh"
            onTriggered: appRoot.api("POST", "/scan")
        }
    }
}
