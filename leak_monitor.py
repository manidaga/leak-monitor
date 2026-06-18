import requests
import time

# ====== CONFIG: yaha apna data daalo ======
GITHUB_TOKEN = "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"
DOMAIN_TO_MONITOR = "nxgsecure.com"
KEYWORDS = ["password", "secret", "api_key", "credentials"]
# ============================================

def check_github_leaks(domain):
    url = "https://api.github.com/search/code"
    headers = {
        "Authorization": f"token {GITHUB_TOKEN}",
        "Accept": "application/vnd.github+json"
    }

    for keyword in KEYWORDS:
        query = f'"{domain}" {keyword}'
        params = {"q": query, "sort": "indexed", "order": "desc"}

        response = requests.get(url, headers=headers, params=params)

        if response.status_code != 200:
            print(f"Error for '{keyword}':", response.status_code, response.text)
            time.sleep(3)
            continue

        data = response.json()
        total = data.get("total_count", 0)
        print(f"\n🔍 Keyword '{keyword}' → {total} matches mile '{domain}' ke liye\n")

        for item in data.get("items", [])[:5]:
            print("⚠️  ALERT - Possible leak mila:")
            print("   Repo:", item["repository"]["full_name"])
            print("   File:", item["path"])
            print("   Link:", item["html_url"])
            print("-" * 50)

        time.sleep(3)  # GitHub search API ka rate limit strict hai, isliye thoda rukna zaroori

if __name__ == "__main__":
    check_github_leaks(DOMAIN_TO_MONITOR)