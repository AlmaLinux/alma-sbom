# AlmaLinux SBOM data management utilities

These utilities consist of:
* __AlmaLinux SBOM CLI__ (`alma-sbom`): creates SBOM records for artifacts produced by the [AlmaLinux Build System](https://github.com/AlmaLinux/build-system). It generates SBOMs for builds, individual RPM packages, and installer ISO images.
* __AlmaLinux Git Notarization Tool__ (`git_notarize.py`): allows AlmaLinux developers to manually notarize [AlmaLinux git sources](https://git.almalinux.org) using the [ImmudbWrapper](https://github.com/AlmaLinux/immudb-wrapper).

For a step-by-step walkthrough with example output, see the [AlmaLinux SBOM User Guide](https://wiki.almalinux.org/documentation/sbom-guide.html).

## Requirements

* Linux with RPM's Python bindings (`python3-rpm`). AlmaLinux installs them by default; on other distributions, install `python3-rpm` first. Every subcommand uses them, and the __iso__ subcommand also relies on Linux-only features (`memfd_create`, `/proc`), so macOS and Windows are not supported. Inside a virtual environment, the [rpm](https://pypi.org/project/rpm/) shim package is installed and loads the system bindings.
* Python >= 3.9
* `git`, since alma-sbom and its `immudb_wrapper` dependency are installed from GitHub
* An internet connection to reach the AlmaLinux Build System and the AlmaLinux immudb instance

All other dependencies are installed automatically; see [setup.py](setup.py) for the full list.

## Getting started with pipx - easier way

[pipx](https://pipx.pypa.io/stable/) is a tool to install and run Python applications in isolated environments.
The pipx package is released in [Fedora EPEL](https://docs.fedoraproject.org/en-US/epel/), so you can install it on AlmaLinux by running `dnf install epel-release` and then `dnf install pipx`.

To install alma-sbom with pipx you can either:
* Install alma-sbom directly from GitHub: `pipx install git+https://github.com/AlmaLinux/alma-sbom.git`
* Clone the alma-sbom git repository and run `pipx install .` inside the cloned repository.

## Getting started with a virtual environment

1. Clone the repository: `git clone https://github.com/AlmaLinux/alma-sbom.git && cd alma-sbom`
2. Create a Python virtual environment: `python3 -m venv env`
3. Activate the virtual environment: `source env/bin/activate`
4. Install alma-sbom and its dependencies: `pip install .`

Either way, you get the `alma-sbom` command. Run `alma-sbom --help` to check the installation.

## Using the AlmaLinux SBOM CLI

```
alma-sbom [global options] {build,package,iso} [subcommand options]
```

There are three subcommands, one for each kind of artifact:

| Subcommand | SBOM for | Required input |
|------------|----------|----------------|
| `build`    | A build in the AlmaLinux Build System, with every package it produced | `--build-id` |
| `package`  | A single RPM package | `--rpm-package-hash` or `--rpm-package` |
| `iso`      | An AlmaLinux installer ISO image, with every RPM package on it | `--iso-image` |

> [!IMPORTANT]
> Global options must be given __before__ the subcommand. For example, `alma-sbom --file-format cyclonedx-json build --build-id 4372` works, but `alma-sbom build --build-id 4372 --file-format cyclonedx-json` fails with `unrecognized arguments`.

### Global options

* __output-file__: The file you want to save the generated SBOM to. If not provided, the resulting SBOM is printed to stdout
* __file-format__: The SBOM standard and file format you want to generate. The default is `spdx-json`. Supported combinations:

  | SBOM standard | Values |
  |---------------|--------|
  | SPDX 2.3      | `spdx-json`, `spdx-xml`, `spdx-yaml`, `spdx-tagvalue`, `spdx-rdf` |
  | CycloneDX 1.6 | `cyclonedx-json`, `cyclonedx-xml` |

* __albs-url__: The URL of the AlmaLinux Build System, if different from the production one, _https://build.almalinux.org_
* __immudb-username__, __immudb-password__, __immudb-database__, __immudb-address__: Connection settings for immudb. They can also be set with the `IMMUDB_USERNAME`, `IMMUDB_PASSWORD`, `IMMUDB_DATABASE` and `IMMUDB_ADDRESS` environment variables. By default, the public read-only credentials and the AlmaLinux immudb instance from the ImmudbWrapper module are used, so you normally don't need to set them
* __immudb-public-key-file__: (Optional) Path of the public key to use for authenticating requests. Can also be set with the `IMMUDB_PUBLIC_KEY_FILE` environment variable
* __verbose__ or __debug__: Print verbose or debug output

### Creating the SBOM of a Build

You can get the SBOM of a Build using the __build__ subcommand, and providing the following argument:
* __build-id__: The ID of the build in the AlmaLinux Build System, as shown in the build URL, e.g. `https://build.almalinux.org/build/4372`

Example to make SBOM of a Build in cyclonedx-json format:
`$ alma-sbom --file-format cyclonedx-json build --build-id 4372`

### Creating the SBOM of a Package

You can get the SBOM of a Package using the __package__ subcommand, and providing exactly one of the following arguments:
* __rpm-package-hash__: The immudb hash of the package. This is the SHA-256 checksum of the `.rpm` file, so you can get it from the build details page in the AlmaLinux Build System or with `sha256sum package.rpm | cut -d' ' -f1`
* __rpm-package__: The path to a local RPM package file

When using __rpm-package__, the package file's hash is looked up in immudb and the result is merged with the metadata from the RPM header. If the package is not found in immudb (for example, it was not built by the AlmaLinux Build System), a warning is printed and the SBOM is generated from the RPM header only.

Example to make SBOM of a Package with rpm-package-hash option in cyclonedx-xml format with verbose output:
`$ alma-sbom --verbose --file-format cyclonedx-xml package --rpm-package-hash b00d871e204ca8cbcae72c37c53ab984fdadc3846c91fb35c315335adfe0699b`

Example to make SBOM of a Package with rpm-package option in spdx-yaml format with debug output:
`$ alma-sbom --debug --file-format spdx-yaml package --rpm-package /path/to/package.rpm`

### Creating the SBOM of an ISO image

You can get the SBOM of an ISO image using the __iso__ subcommand, and providing the following argument:
* __iso-image__: Path to the AlmaLinux DVD or Minimal installer ISO image that you want to generate the SBOM for. Boot images aren't supported, since they don't contain packages, and ISO images of other distributions are rejected

Every RPM package on the image is read and, like with __rpm-package__, enriched with immudb data when available. Large images such as the DVD contain thousands of packages, so this can take a while; use __debug__ to see progress.

Example to make an SBOM of an ISO image in the default format (`spdx-json`):
`$ alma-sbom --output-file iso.spdx.json iso --iso-image /path/to/isoimage`

### Troubleshooting

* `Error opening RPM package: public key not available` with __rpm-package__ or __iso__: the system `rpm` library verifies package signatures and the AlmaLinux GPG key for that package's major version isn't imported. This can happen on non-AlmaLinux hosts or when checking packages from a different major version than the host. Import the matching key, `sudo rpm --import https://repo.almalinux.org/almalinux/RPM-GPG-KEY-AlmaLinux-<major version>` (`8`, `9` or `10`), or get the hash with `sha256sum package.rpm | cut -d' ' -f1` and use __rpm-package-hash__ instead.
* `Failed to get data from immudb for hash value: ...` with __rpm-package-hash__: the hash is not a notarized package hash. Make sure you are using the 64-character SHA-256 hash of the package, not a git commit hash.

## Using the AlmaLinux Git Notarization Tool

When importing git sources from CentOS, these are notarized using Immudb, however, there are corner cases where these sources can't be notarized.
For this reason, this tool has been created in order to allow AlmaLinux developers to manually notarize AlmaLinux sources that couldn't be notarized at import time.

To summarize what the tool does:
* It checks whether an AlmaLinux git source's commit has a git tag assigned according to the AlmaLinux tagging conventions
* If this tag is "modified" according to the AlmaLinux tagging conventions, then the tool will try to find a matching tag in a corresponding upstream tag
* If the matching tag is found, the tool will authenticate its commit and take its Immudb hash if found. This hash will be added as an attribute of an AlmaLinux source Immudb record
* If the matching tag/commit is not notarized, the tool can notarize it and then use that hash as an attribute when notarizing the AlmaLinux source
* If no upstream matching tag can be found, the tool allows notarizing the AlmaLinux source without having a notarized upstream corresponding tag

The AlmaLinux Git Notarization Tool accepts the following arguments:
* __immudb-username__: The immudb username, must be provided either by setting the environmental variable or by using this option to notarize sources
* __immudb-password__: The immudb password, must be provided either by setting the environmental variable or by using this option to notarize sources
* __immudb-database__: The immudb database name, could be provided either by setting the environmental variable or by using this option, by default uses value from ImmudbWrapper module
* __immudb-address__: The immudb host address, could be provided either by setting the environmental variable or by using this option, by default uses value from ImmudbWrapper module
* __immudb-public-key-file__: (Optional) Path of the public key to use for authenticating requests, must be provided either by setting the environmental variable or by using this option
* __local-git-repo__: The path to a local AlmaLinux git source repository. If not provided, uses the current working directory
* __notarize-without-upstream-hash__: Use this option if you want to force the notarization of an AlmaLinux commit even when there's no matched upstream tag
* __notarize-upstream-tag__: Use this option if you want to force the notarization of an upstream tag before notarizing an AlmaLinux source
* __notarize-without-imported-source-notarization__: Use this option if you want to force the notarization of an upstream tag without an imported source notarization
* __debug__: This option will make the tool to display debug information while running, which could be useful when diagnosing a problem in the tool

There are no mandatory arguments to pass (unless strictly required to force a notarization), if you are currently in a local clone of an AlmaLinux source, you can run `python /path/to/git_notarize.py`.
If you want to specify the folder, you should run `python /path/to/git_notarize.py --local-git-repo <path to local copy of a git repo>`.

Note that this tool is meant for AlmaLinux developers that have write permissions into [git.almalinux.org](https://git.almalinux.org) and that have the AlmaLinux Immudb credentials required to notarize artifacts on behalf of AlmaLinux

## Contributing to Alma SBOM

Any question? Found a bug? File an [issue](https://github.com/AlmaLinux/alma-sbom/issues).
Do you want to contribute with source code?
1. Fork the repository on GitHub
2. Create a new feature branch
3. Write your change
4. Submit a pull request

To run the tests, install the development dependencies with `pip install -e .[dev]` and run `pytest tests/pytest/`.
