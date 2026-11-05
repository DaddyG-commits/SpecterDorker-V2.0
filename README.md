⚡ SPECTERDOCKER v2.0 // The Cyber Intelligence Core
SPECTERDOCKER v2.0 is a modern desktop utility designed to streamline Open Source Intelligence (OSINT) gathering and defensive surface auditing. Built using ⁠customtkinter⁠, it offers an intuitive graphical dashboard for constructing and launching targeted Google search operator queries to identify publicly exposed assets, configuration leaks, and sensitive files.
✨ Features
￼ 🎯 Targeted Domain & IP Auditing: Focus search vectors on a specific domain (⁠example.com⁠) or IPv4 address.
￼ 📚 Pre-configured Query Matrix: Includes quick-launch queries for common operational risks:
￼ Exposed Environment Secrets (⁠.env⁠, ⁠JWT_SECRET⁠, passwords)
￼ Public Git Repositories (⁠/.git⁠)
￼ Open Amazon S3 Buckets
￼ Database Log & Configuration Files
￼ Unprotected Jenkins Console Outputs
￼ Exposed SSH Private Keys & SSL Credentials
￼ 💻 Built-in Clipboard Tools: Quick action buttons to Cut, Copy, and Paste domain targets directly into the application.
￼ 🖥️ Live Console & Thread-Safe Logging: Asynchronous execution model ensures the UI remains responsive while logging activity to an interactive visual terminal.
￼ 🌐 Browser Integration: Automatically formats, URL-encodes, and dispatches compiled query payloads directly into your default system browser.
🛠️ Requirements
￼ Python 3.8 or higher
￼ Windows, macOS, or Linux
Python Dependencies
￼ ⁠customtkinter⁠
￼ ⁠tkinter⁠ ( standard with most Python distributions )
🚀 Installation & Setup
📖 Usage Guide
1. Launch the Core: Open the application via command line or executable.
2. Set Target Asset (Optional): Enter a target domain (e.g., ⁠example.com⁠) or IP address into the input field. If left empty, the tool defaults to global query mode.
3. Select Query Class: Choose a vulnerability category from the dropdown menu (e.g., ⁠⚡ Exposed Credentials (.env)⁠).
4. Deploy Intelligence Ping: Click DEPLOY INTELLIGENCE PING. The application will assemble the query, log the status in the internal console, and launch the search in your default web browser.
⚠️ Disclaimer
This tool is provided for educational and defensive auditing purposes only. Always ensure you have explicit permission before auditing third-party infrastructure. The developers assume no liability for misuse or unauthorized activities.