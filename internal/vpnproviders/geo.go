package vpnproviders

import "strings"

var countryNameToCode = map[string]string{
	"afghanistan": "AF", "albania": "AL", "algeria": "DZ", "andorra": "AD",
	"angola": "AO", "argentina": "AR", "armenia": "AM", "australia": "AU",
	"austria": "AT", "azerbaijan": "AZ", "bahamas": "BS", "bahrain": "BH",
	"bangladesh": "BD", "belarus": "BY", "belgium": "BE", "belize": "BZ",
	"benin": "BJ", "bhutan": "BT", "bolivia": "BO",
	"bosnia and herzegovina": "BA", "bosnia": "BA", "botswana": "BW",
	"brazil": "BR", "brunei": "BN", "bulgaria": "BG", "burkina faso": "BF",
	"cambodia": "KH", "cameroon": "CM", "canada": "CA", "chile": "CL",
	"china": "CN", "colombia": "CO", "costa rica": "CR", "croatia": "HR",
	"cuba": "CU", "cyprus": "CY", "czech republic": "CZ", "czechia": "CZ",
	"denmark": "DK", "dominican republic": "DO", "ecuador": "EC",
	"egypt": "EG", "el salvador": "SV", "estonia": "EE", "ethiopia": "ET",
	"finland": "FI", "france": "FR", "georgia": "GE", "germany": "DE",
	"ghana": "GH", "greece": "GR", "guatemala": "GT", "honduras": "HN",
	"hong kong": "HK", "hungary": "HU", "iceland": "IS", "india": "IN",
	"indonesia": "ID", "iran": "IR", "iraq": "IQ", "ireland": "IE",
	"israel": "IL", "italy": "IT", "jamaica": "JM", "japan": "JP",
	"jordan": "JO", "kazakhstan": "KZ", "kenya": "KE", "kosovo": "XK",
	"kuwait": "KW", "kyrgyzstan": "KG", "laos": "LA", "latvia": "LV",
	"lebanon": "LB", "libya": "LY", "liechtenstein": "LI", "lithuania": "LT",
	"luxembourg": "LU", "macau": "MO", "madagascar": "MG", "malaysia": "MY",
	"maldives": "MV", "malta": "MT", "mauritius": "MU", "mexico": "MX",
	"moldova": "MD", "monaco": "MC", "mongolia": "MN", "montenegro": "ME",
	"morocco": "MA", "mozambique": "MZ", "myanmar": "MM", "namibia": "NA",
	"nepal": "NP", "netherlands": "NL", "holland": "NL", "new zealand": "NZ",
	"nicaragua": "NI", "nigeria": "NG", "north macedonia": "MK",
	"macedonia": "MK", "norway": "NO", "oman": "OM", "pakistan": "PK",
	"palestine": "PS", "panama": "PA", "paraguay": "PY", "peru": "PE",
	"philippines": "PH", "poland": "PL", "portugal": "PT", "qatar": "QA",
	"romania": "RO", "russia": "RU", "rwanda": "RW", "saudi arabia": "SA",
	"senegal": "SN", "serbia": "RS", "seychelles": "SC", "singapore": "SG",
	"slovakia": "SK", "slovenia": "SI", "somalia": "SO", "south africa": "ZA",
	"south korea": "KR", "korea": "KR", "spain": "ES", "sri lanka": "LK",
	"sudan": "SD", "sweden": "SE", "switzerland": "CH", "syria": "SY",
	"taiwan": "TW", "tajikistan": "TJ", "tanzania": "TZ", "thailand": "TH",
	"trinidad and tobago": "TT", "tunisia": "TN", "turkey": "TR",
	"turkiye": "TR", "turkmenistan": "TM", "uganda": "UG", "ukraine": "UA",
	"united arab emirates": "AE", "uae": "AE", "united kingdom": "GB",
	"great britain": "GB", "england": "GB", "scotland": "GB", "wales": "GB",
	"uk": "GB", "united states": "US", "united states of america": "US",
	"usa": "US", "america": "US", "uruguay": "UY", "uzbekistan": "UZ",
	"venezuela": "VE", "vietnam": "VN", "yemen": "YE", "zambia": "ZM",
	"zimbabwe": "ZW",
}

var countryCodeToName = func() map[string]string {
	out := make(map[string]string, len(countryNameToCode))
	for name, code := range countryNameToCode {
		if _, exists := out[code]; exists {
			continue
		}
		words := strings.Fields(name)
		for i, w := range words {
			if w == "and" || w == "of" {
				continue
			}
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
		out[code] = strings.Join(words, " ")
	}
	out["GB"] = "United Kingdom"
	out["US"] = "United States"
	out["NL"] = "Netherlands"
	out["CZ"] = "Czech Republic"
	out["KR"] = "South Korea"
	out["AE"] = "United Arab Emirates"
	out["TR"] = "Turkey"
	out["HK"] = "Hong Kong"
	out["NZ"] = "New Zealand"
	out["ZA"] = "South Africa"
	out["BA"] = "Bosnia and Herzegovina"
	out["MK"] = "North Macedonia"
	out["DO"] = "Dominican Republic"
	out["CR"] = "Costa Rica"
	out["SV"] = "El Salvador"
	out["SA"] = "Saudi Arabia"
	out["LK"] = "Sri Lanka"
	out["TT"] = "Trinidad and Tobago"
	return out
}()

var cityToCountryCode = map[string]string{
	"frankfurt": "DE", "berlin": "DE", "munich": "DE", "hamburg": "DE",
	"dusseldorf": "DE", "duesseldorf": "DE", "nuremberg": "DE",
	"stuttgart": "DE", "cologne": "DE",
	"amsterdam": "NL", "rotterdam": "NL", "the hague": "NL",
	"london": "GB", "manchester": "GB", "edinburgh": "GB",
	"paris": "FR", "marseille": "FR", "lyon": "FR",
	"zurich": "CH", "geneva": "CH", "bern": "CH",
	"vienna": "AT", "graz": "AT",
	"brussels": "BE", "antwerp": "BE",
	"stockholm": "SE", "gothenburg": "SE", "malmo": "SE",
	"oslo": "NO", "bergen": "NO",
	"copenhagen": "DK",
	"helsinki":   "FI", "tampere": "FI",
	"reykjavik": "IS",
	"dublin":    "IE",
	"madrid":    "ES", "barcelona": "ES", "valencia": "ES",
	"lisbon": "PT", "porto": "PT",
	"rome": "IT", "milan": "IT", "turin": "IT",
	"warsaw": "PL", "krakow": "PL", "gdansk": "PL",
	"prague": "CZ", "brno": "CZ",
	"budapest":  "HU",
	"bucharest": "RO",
	"sofia":     "BG",
	"zagreb":    "HR",
	"belgrade":  "RS",
	"athens":    "GR", "thessaloniki": "GR",
	"istanbul": "TR", "ankara": "TR",
	"kyiv": "UA", "kiev": "UA", "odessa": "UA",
	"moscow": "RU", "saint petersburg": "RU", "st petersburg": "RU",
	"riga": "LV", "tallinn": "EE", "vilnius": "LT",
	"bratislava": "SK", "ljubljana": "SI",
	"luxembourg": "LU",
	"new york":   "US", "los angeles": "US", "chicago": "US", "dallas": "US",
	"denver": "US", "seattle": "US", "miami": "US", "atlanta": "US",
	"phoenix": "US", "houston": "US", "san jose": "US", "ashburn": "US",
	"salt lake city": "US", "las vegas": "US", "boston": "US",
	"washington": "US", "portland": "US", "charlotte": "US",
	"toronto": "CA", "vancouver": "CA", "montreal": "CA", "calgary": "CA",
	"mexico city": "MX",
	"sao paulo":   "BR", "rio de janeiro": "BR",
	"buenos aires": "AR", "santiago": "CL", "bogota": "CO", "lima": "PE",
	"tokyo": "JP", "osaka": "JP",
	"singapore": "SG",
	"hong kong": "HK",
	"taipei":    "TW",
	"seoul":     "KR",
	"sydney":    "AU", "melbourne": "AU", "perth": "AU", "brisbane": "AU",
	"auckland": "NZ",
	"mumbai":   "IN", "delhi": "IN", "bangalore": "IN", "chennai": "IN",
	"jakarta": "ID", "kuala lumpur": "MY", "bangkok": "TH",
	"ho chi minh city": "VN", "hanoi": "VN", "manila": "PH",
	"johannesburg": "ZA", "cape town": "ZA",
	"dubai": "AE", "abu dhabi": "AE",
	"tel aviv": "IL",
	"cairo":    "EG", "lagos": "NG", "nairobi": "KE", "accra": "GH",
	"casablanca": "MA", "tunis": "TN", "algiers": "DZ",
	"chisinau": "MD", "minsk": "BY", "tbilisi": "GE", "yerevan": "AM",
	"baku": "AZ", "almaty": "KZ", "tashkent": "UZ",
	"tehran": "IR", "karachi": "PK", "dhaka": "BD", "colombo": "LK",
	"kathmandu": "NP",
}

func CountryCodeForName(name string) string {
	key := strings.TrimSpace(strings.ToLower(strings.ReplaceAll(name, "-", " ")))
	key = strings.Join(strings.Fields(key), " ")
	if code, ok := countryNameToCode[key]; ok {
		return code
	}
	return ""
}

func CountryNameForCode(code string) string {
	return countryCodeToName[strings.ToUpper(strings.TrimSpace(code))]
}

func IsCountryCode(raw string) bool {
	code := strings.ToUpper(strings.TrimSpace(raw))
	if len(code) != 2 {
		return false
	}
	_, ok := countryCodeToName[code]
	return ok
}

func CountryCodeForCity(city string) string {
	key := strings.TrimSpace(strings.ToLower(strings.ReplaceAll(city, "-", " ")))
	key = strings.Join(strings.Fields(key), " ")
	if code, ok := cityToCountryCode[key]; ok {
		return code
	}
	return ""
}

func TitleWords(raw string) string {
	words := strings.Fields(strings.ReplaceAll(strings.TrimSpace(raw), "-", " "))
	for i, w := range words {
		lower := strings.ToLower(w)
		if lower == "" {
			continue
		}
		words[i] = strings.ToUpper(lower[:1]) + lower[1:]
	}
	return strings.Join(words, " ")
}
