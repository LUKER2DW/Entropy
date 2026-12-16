// KWin can see the Wayland app ID, but not the executable of a process
// that disabled dumps. Its layer-shell prompt has no app ID. Match other
// surfaces of the same live Wayland client process, without caching PIDs.
function isDesktop(window) {
    return String(window.resourceClass) === "vault-desktop";
}

function protect(window) {
    if (window.excludeFromCapture === false) {
        window.excludeFromCapture = true;
    }
}

function check(window) {
    if (isDesktop(window)) {
        protect(window);
        if (window.pid > 0) {
            workspace.windowList().forEach(other => {
                if (other.pid === window.pid) protect(other);
            });
        }
    } else if (window.pid > 0 && workspace.windowList().some(other =>
        other.pid === window.pid && isDesktop(other))) {
        protect(window);
    }
}

function watch(window) {
    check(window);
    if (window.windowClassChanged) {
        window.windowClassChanged.connect(() => check(window));
    }
}

workspace.windowAdded.connect(watch);
workspace.windowList().forEach(watch);
