import QtQuick 2.6
import Sailfish.Silica 1.0
import "pages"
import "cover"

ApplicationWindow {
    id: appRoot
    initialPage: Component { MainPage { } }
    cover: Qt.resolvedUrl("cover/CoverPage.qml")
    allowedOrientations: defaultAllowedOrientations

    property var daemonState: ({
        device_name: "Sailfish OS",
        sftp_enabled: true,
        sftp_user: "defaultuser",
        devices: []
    })

    function api(method, path, body, cb) {
        var xhr = new XMLHttpRequest()
        xhr.open(method, "http://127.0.0.1:17172" + path, true)
        xhr.onreadystatechange = function() {
            if (xhr.readyState === XMLHttpRequest.DONE) {
                if (xhr.status === 200 && cb) {
                    try { cb(JSON.parse(xhr.responseText)) } catch (e) {}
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
        running: true
        repeat: true
        triggeredOnStart: true
        onTriggered: appRoot.refresh()
    }
}
