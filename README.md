# IBPS PDF Extractor — DNS fix

Replace the `main.py` in your GitHub repository with this version and commit the change. Render should redeploy automatically.

This version removes a separate synchronous DNS pre-check that can fail on some hosted runtimes. Requests and redirects remain restricted to HTTPS hosts under `ibps.in`. If the app still cannot resolve the host, check outbound DNS/network access in the hosting provider.
