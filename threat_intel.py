
import ipaddress
import requests
import streamlit as st


def check_ip_reputation(ip_address):
    """Check a public IP address using VirusTotal."""

    try:
        ip = ipaddress.ip_address(ip_address)

        if not ip.is_global:
            return {"error": "Enter a valid public IP address."}

        api_key = st.secrets.get("VIRUSTOTAL_API_KEY")

        if not api_key:
            return {"error": "VirusTotal API key is not configured."}

        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"

        headers = {
            "x-apikey": api_key
        }

        response = requests.get(
            url,
            headers=headers,
            timeout=15
        )

        if response.status_code == 404:
            return {"error": "IP not found in VirusTotal."}

        if response.status_code == 429:
            return {"error": "VirusTotal API rate limit reached."}

        if response.status_code in (401, 403):
            return {"error": "VirusTotal API authentication failed."}

        response.raise_for_status()

        data = response.json()["data"]["attributes"]

        stats = data.get("last_analysis_stats", {})

        return {
            "ip": str(ip),
            "country": data.get("country", "Unknown"),
            "owner": data.get("as_owner", "Unknown"),
            "reputation": data.get("reputation", 0),
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0)
        }

    except ValueError:
        return {"error": "Invalid IP address."}

    except requests.RequestException:
        return {"error": "Unable to connect to VirusTotal."}
