"""Exercise the real platform keyring with a disposable random value."""
import secrets,sys,keyring
def main():
    backend=keyring.get_keyring()
    module=type(backend).__module__
    expected={"darwin":"keyring.backends.macOS","win32":"keyring.backends.Windows","linux":"keyring.backends.SecretService"}.get(sys.platform)
    if not expected or not module.startswith(expected):
        raise SystemExit("non-native or unsupported keyring backend: "+module)
    account="datheon-native-ci-"+secrets.token_hex(12)
    secret=secrets.token_urlsafe(32)
    try:
        keyring.set_password("datheon-native-keyring-test",account,secret)
        if keyring.get_password("datheon-native-keyring-test",account)!=secret:
            raise AssertionError("native keyring read-after-write mismatch")
    finally:
        try: keyring.delete_password("datheon-native-keyring-test",account)
        except keyring.errors.PasswordDeleteError: pass
    print("native keyring smoke test passed: "+module)
if __name__=="__main__": main()
