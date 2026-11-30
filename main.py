"""
Entry point: reads a URL from the command line, runs it through the
classifier, and prints the result (score, classification, and which
indicators triggered).
"""

import sys

from classifier import classify


def main() -> None:
    if len(sys.argv) != 2:
        print("Usage: python main.py <url>")
        sys.exit(1)

    url = sys.argv[1]
    result = classify(url)

    print(f"URL: {result['url']}")
    print(f"Score: {result['score']}")
    print(f"Classification: {result['classification']}")
    if result["triggered"]:
        print("Triggered indicators:")
        for name in result["triggered"]:
            print(f"  - {name}")
    else:
        print("Triggered indicators: none")


if __name__ == "__main__":
    main()
