"""Country names for the whole platform: one list, used by the news tagger and the threat map."""
from __future__ import annotations

import re

NAME2ISO = {"United States": "US", "Australia": "AU", "United Kingdom": "GB", "Germany": "DE", "France": "FR", "Italy": "IT", "Spain": "ES",
            "Canada": "CA", "Japan": "JP", "China": "CN", "India": "IN", "Russia": "RU", "Ukraine": "UA", "Israel": "IL", "Iran": "IR",
            "Brazil": "BR", "Netherlands": "NL", "Poland": "PL", "Singapore": "SG", "South Korea": "KR", "North Korea": "KP", "Ireland": "IE",
            "Turkey": "TR", "Mexico": "MX", "Taiwan": "TW", "Sweden": "SE", "Switzerland": "CH", "Belgium": "BE", "Norway": "NO", "Denmark": "DK",
            "Finland": "FI", "New Zealand": "NZ", "South Africa": "ZA", "Indonesia": "ID", "Philippines": "PH", "Vietnam": "VN", "Thailand": "TH",
            "Malaysia": "MY", "Pakistan": "PK", "Saudi Arabia": "SA", "United Arab Emirates": "AE", "Egypt": "EG", "Nigeria": "NG", "Argentina": "AR",
            "Colombia": "CO", "Chile": "CL", "Austria": "AT", "Czech Republic": "CZ", "Czechia": "CZ", "Romania": "RO", "Hungary": "HU", "Greece": "GR",
            "Portugal": "PT", "Hong Kong": "HK", "Belarus": "BY", "Kuwait": "KW", "Jordan": "JO", "Cyprus": "CY", "Lithuania": "LT", "Latvia": "LV",
            "Estonia": "EE", "Bangladesh": "BD", "Kenya": "KE", "Qatar": "QA", "Lebanon": "LB", "Iraq": "IQ", "Syria": "SY"}

NAME2ISO.update({'Peru': 'PE', 'Bulgaria': 'BG', 'Croatia': 'HR', 'Serbia': 'RS', 'Slovakia': 'SK', 'Slovenia': 'SI', 'Morocco': 'MA', 'Algeria': 'DZ', 'Tunisia': 'TN', 'Ghana': 'GH', 'Ethiopia': 'ET', 'Tanzania': 'TZ', 'Uganda': 'UG', 'Sri Lanka': 'LK', 'Nepal': 'NP', 'Kazakhstan': 'KZ', 'Iceland': 'IS', 'Luxembourg': 'LU', 'Malta': 'MT', 'Ecuador': 'EC', 'Venezuela': 'VE', 'Uruguay': 'UY', 'Panama': 'PA', 'Costa Rica': 'CR', 'Dominican Republic': 'DO', 'Guatemala': 'GT', 'Bolivia': 'BO', 'Paraguay': 'PY', 'Cuba': 'CU', 'Oman': 'OM', 'Bahrain': 'BH', 'Afghanistan': 'AF', 'Myanmar': 'MM', 'Burma': 'MM', 'Cambodia': 'KH', 'Laos': 'LA', 'Mongolia': 'MN', 'Uzbekistan': 'UZ', 'Azerbaijan': 'AZ', 'Armenia': 'AM', 'Albania': 'AL', 'Bosnia and Herzegovina': 'BA', 'North Macedonia': 'MK', 'Moldova': 'MD', 'Montenegro': 'ME', 'Brunei': 'BN', 'Zimbabwe': 'ZW', 'Zambia': 'ZM', 'Mozambique': 'MZ', 'Angola': 'AO', 'Senegal': 'SN', 'Ivory Coast': 'CI', 'Cameroon': 'CM', 'Sudan': 'SD', 'Libya': 'LY', 'Yemen': 'YE', 'Palestine': 'PS', 'Trinidad and Tobago': 'TT', 'Jamaica': 'JM', 'Mauritius': 'MU', 'Namibia': 'NA', 'Botswana': 'BW', 'Rwanda': 'RW', 'Somalia': 'SO', 'Türkiye': 'TR', 'Turkiye': 'TR', 'Syria': 'SY'})

# short names and cities people use in headlines
NAME2ISO.update({"UAE": "AE", "U.A.E.": "AE", "Emirates": "AE", "Dubai": "AE", "Abu Dhabi": "AE", "Sharjah": "AE", "Britain": "GB", "UK": "GB", "U.K.": "GB", "England": "GB", "Scotland": "GB", "Wales": "GB",
                 "Holland": "NL", "USA": "US", "U.S.": "US", "America": "US", "Hong Kong": "HK", "Colombo": "LK", "Delhi": "IN", "Mumbai": "IN", "Karachi": "PK", "Islamabad": "PK", "Dhaka": "BD", "Kathmandu": "NP"})
ISO2NAME: dict = {}
for _n, _i in NAME2ISO.items():
    ISO2NAME.setdefault(_i, _n)

GEO_RX = re.compile(r"\b(" + "|".join(sorted((re.escape(n) for n in NAME2ISO), key=len, reverse=True)) + r")\b")


def geo_names(text: str) -> list:
    """Countries named in a headline, in the order they appear, at most two."""
    out = []
    for m in GEO_RX.finditer(text):
        iso = NAME2ISO[m.group(1)]
        if iso not in out:
            out.append(iso)
    return out[:2]



DEMONYMS = {"IN": "Indian", "PK": "Pakistani", "LK": "Sri Lankan", "BD": "Bangladeshi", "NP": "Nepali|Nepalese", "TW": "Taiwanese|Taiwan's", "CN": "Chinese", "JP": "Japanese", "KR": "South Korean",
             "SG": "Singaporean", "MY": "Malaysian", "ID": "Indonesian", "PH": "Philippine|Filipino", "TH": "Thai", "VN": "Vietnamese", "AU": "Australian", "NZ": "New Zealand(?:er)?", "CA": "Canadian",
             "GB": "British|U\\.K\\.|UK", "FR": "French", "DE": "German", "IT": "Italian", "ES": "Spanish", "NL": "Dutch", "PL": "Polish", "SE": "Swedish", "NO": "Norwegian", "DK": "Danish",
             "FI": "Finnish", "CH": "Swiss", "BE": "Belgian", "IE": "Irish", "RU": "Russian", "UA": "Ukrainian", "TR": "Turkish", "IL": "Israeli", "IR": "Iranian", "SA": "Saudi", "AE": "Emirati|UAE|Dubai|Abu Dhabi",
             "EG": "Egyptian", "NG": "Nigerian", "KE": "Kenyan", "ZA": "South African", "BR": "Brazilian", "MX": "Mexican", "AR": "Argentin(?:e|ian)", "CO": "Colombian", "CL": "Chilean", "US": "U\\.S\\."}
DEMO_RX = [(iso, re.compile(r"\b(?:" + rx + r")\b")) for iso, rx in DEMONYMS.items()]


def geo_extra(title: str) -> list:
    """A country read from an adjective in the headline (Indian, Taiwanese, UK). Used only when no country name is in it."""
    hits = [iso for iso, rx in DEMO_RX if rx.search(title)]
    return hits[:1] if len(hits) == 1 else []


