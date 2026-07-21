# capa Ghidra Java Script

`RunCapaExternalConsole.java` runs the standalone Mandiant capa executable against the program currently open in Ghidra and adds the results to the analysis.

The script uses capa's JSON output to add capability comments, supporting evidence comments, and ATT&CK or MBC bookmarks. It does not rename functions.

Capa library rules are still used during analysis, but they are not added as separate findings. These rules are internal helpers used by higher-level capability detections.

## Requirements

- Ghidra
- The standalone capa executable
- Access to the original executable loaded into Ghidra

## Installation

1. Open **Window > Script Manager** in Ghidra.
2. Create a new Java script named `RunCapaExternalConsole.java`.
3. Replace the generated contents with the supplied script.
4. Save the file and refresh Script Manager.

## Usage

1. Open and analyse a program in Ghidra.
2. Run **Run external capa (console)** from Script Manager.
3. Select the standalone `capa` or `capa.exe` file when prompted.
4. Review progress and completion details in the Ghidra console.

The capa executable path is remembered after the first run. By default, capa's bundled rules are used. Custom rules and other behaviour can be changed using the constants near the top of the script.
