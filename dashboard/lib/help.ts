// "Page help": the words each page uses, in one sentence each.
export const HELP: Record<string, [string, string][]> = {
  "/dashboard": [
    ["Circle:", "every line is one open port. A longer line means a higher risk."],
    ["Sockets:", "the same ports, with the service behind each one. Choose one to see its score."],
    ["Risk:", "0 to 100. It joins how severe a weakness is with how likely an attack is."],
    ["Grade:", "A below 20, B below 40, C below 60, D below 80, F from 80. The highest risk on a machine sets its grade."],
    ["Used in real attacks:", "the weakness is on the CISA KEV list of flaws that attackers are using."],
    ["Severity:", "how bad a weakness can be (from CVSS). The risk also counts how likely an attack is."],
  ],
  "/assets": [
    ["Address map:", "each small box is one address on the lab network. The scanner asks every allowed address to answer."],
    ["Unknown device:", "nobody has approved this device yet. It adds 6 points to every risk score on it."],
    ["Mark as known:", "an admin approves the device. If its hardware address (MAC) changes later, it becomes unknown again."],
    ["Grade:", "A below 20, B below 40, C below 60, D below 80, F from 80. The highest risk on a machine sets its grade."],
  ],
  "/vulnerabilities": [
    ["CVE:", "the public ID of a known weakness."],
    ["CVSS:", "how severe a weakness is on paper, 0 to 10."],
    ["EPSS:", "the chance that attackers use this weakness in the next 30 days."],
    ["KEV:", "the CISA list of weaknesses already used in real attacks."],
    ["Unconfirmed:", "the software matches, but its exact version could not be proved. Check the machine before fixing."],
    ["Nuclei and NetExec:", "tools that test the machine itself. The other findings come from matching software versions with CVEs."],
  ],
  "/alerts": [
    ["Alerts", "tell you what changed on the network since the scan before."],
    ["Findings", "are the weaknesses themselves. They are on the Vulnerabilities page."],
  ],
  "/settings": [
    ["Green socket:", "this part is working. It turns red when something is missing, with the step to repair it."],
    ["Allowed network:", "a safety rule. The scanner never contacts an address outside it."],
  ],
};
