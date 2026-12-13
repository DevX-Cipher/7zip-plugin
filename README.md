# 7Zip Plugins

## Description

7Zip Plugins is a utility for the 7-Zip file manager that allows users to unpack various types of archives (.exe, .zip, Nintendo Switch files and more) with ease. This is a beta version, and the tool allows users to interact with and unpack files from different plugins, providing flexibility and functionality. We appreciate your feedback as we continue to enhance the tool.

## Features

* Seamlessly integrates with the 7-Zip file manager.
* Extracts plugin-based archives (.exe or .zip) effortlessly.
* Opens Nintendo Switch NRO, NSP, XCI and NCA files.
* User-friendly interface for quick access to unpacking features.

## Requirements

* [7-Zip](https://www.7-zip.org/download.html) installed on your system.

## Installation

1. Download and install 7-Zip from [7-zip.org](https://www.7-zip.org/download.html).
2. Clone this repository or download the source code files:

```
git clone https://github.com/DevX-Cipher/7zip-plugin.git
```

3. Build the plugin and copy the DLL to `C:\Program Files\7-Zip\Formats\` (create the folder if needed).
4. Restart 7-Zip.

## Switch NCA Keys

NCA files need your own keys, which are not included. Place them here:

```
%USERPROFILE%\.switch\prod.keys
%USERPROFILE%\.switch\title.keys
```

## Usage

After installation, you can unpack a plugin archive directly through the 7-Zip file manager:

1. Open the 7-Zip File Manager.
2. Navigate to the directory containing your plugin archive.
3. Right-click on the archive file (e.g., `example.exe`).

## Beta Version Note

This tool is currently in beta. Please be aware that some features may still need improvement.

## License

This project is licensed under the MIT License. See the [LICENSE](https://github.com/DevX-Cipher/7zip-plugin/blob/main/LICENSE) file for more details.

## Contributing

Contributions are welcome! If you'd like to contribute, please fork the repository and submit a pull request. Ensure your changes are well-documented and tested.

## Acknowledgments

* Special thanks to the team behind [7-Zip](https://www.7-zip.org/) for providing an excellent compression tool.

## Contact

For any inquiries or issues, please open an issue on GitHub.
