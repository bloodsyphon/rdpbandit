# Build a Debian package

Use a native Debian or Ubuntu build host with GTK 4.14 or newer. In addition to
Rust and Cargo, install `build-essential`, `pkg-config`, `libgtk-4-dev`,
`libasound2-dev`, `dpkg-dev`, `binutils`, and Python 3.9 or newer.

From the repository root:

```sh
python3 packaging/build-deb.py
```

The script builds from `Cargo.lock` and writes `rdpbandit_<version>_<arch>.deb`
to Cargo's target directory (`target/` by default). It does not install the
package. Runtime library requirements are derived on the build host; build on
the oldest distribution you intend to support and test the package there.

To install the `0.1.2` amd64 build, for example:

```sh
sudo apt install ./target/rdpbandit_0.1.2_amd64.deb
```

Publish the `.deb` as a GitHub Release asset rather than committing the binary
package to the source repository.
