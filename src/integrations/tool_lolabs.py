import json

def binary_lookup(bin_name):

	finding = {}

	with open('lolbas.json') as fp:

		lolabs_data = json.load(fp)

	for entry in lolabs_data:

		if entry['Name'].lower() == bin_name.lower():

			finding['description'] = entry['Description']

			finding['full_paths'] = entry['Full_Path']

			finding['command_lines'] = []

			for _cmd in entry['Commands']:

				finding['command_lines'].append({'command_line': _cmd['Command'], 'description': _cmd['Description']})

			return finding

	return {'lookup_result': f"The {bin_name} binary is not a known LOLBIN."}


if __name__ == "__main__":

	bin_name = "mshta.exe"

	e = binary_lookup(bin_name)
	print(json.dumps(e, indent=4))

	bin_name = "nononon.exe"
	e = binary_lookup(bin_name)
	print(json.dumps(e, indent=4))

