from tavily import TavilyClient
from config import TAVILY_API_KEY

TAVILY_API_KEY = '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'


threat_websites = [
    "adsecurity.org",
    "elastic.co",
    "cybertriage.com",
    "hackthebox.com",
    "attack.mitre.org",
    "secura.com",
    "xpnsec.com",
    "redcanary.com",
    "detect.fyi",
    "splunk.com",
    "withsecure.com",
    "specterops.io",
    "jpcert.or.jp",
    "microsoft.com",
    "palantir.com",
    "sans.org",
	"docs.aws.amazon.com",
	"cloud.google.com",
	"nccgroup.com",
	"netwrix.com",
	"thedfirreport.com",
	"nviso.eu",
	"cyber.gov.au"

]


def tool_websearch_threat(query):
	
	tavily_client = TavilyClient(api_key=TAVILY_API_KEY)
	response = tavily_client.search(query=query,
		search_depth="advanced",
		include_domains=threat_websites,
		include_answer="advanced",
		include_raw_content=True,
		max_results=5)

	return response

def tool_websearch_general(query):
	
	tavily_client = TavilyClient(api_key=TAVILY_API_KEY)
	response = tavily_client.search(query=query,
		search_depth="advanced",
		include_answer="advanced",
		include_raw_content=True,
		max_results=5)

	return response

def tool_websearch_threat_answer(query):
	return tool_websearch_threat(query)['answer']

def tool_websearch_general_answer(query):
	return tool_websearch_general(query)['answer']

def tool_websearch_threat_content(query):

	content = ""
	response = tool_websearch_threat(query)
	content += response['answer'] + "\n"
	for resp in response['results']:
		content += resp['content']
	return content

def tool_websearch_general_content(query):

	content = ""
	response = tool_websearch_general(query)
	content += response['answer'] + "\n"
	for resp in response['results']:
		content += resp['content']
	return content

#print(f"-> Answer: {tool_websearch_threat_content('How to detect PSEXEC lateral mouvement')}")

#for result in response['results']:
#	print(f"# {result['title']}: {result['content']}.\n")

	#print(f"[+] Raw Content: {result['raw_content']}.\n")
