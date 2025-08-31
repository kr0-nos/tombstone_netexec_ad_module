from impacket.ldap import ldap, ldapasn1
from impacket.ldap.ldap import LDAPConnection, LDAPSearchError
from nxc.paths import NXC_PATH

class NXCModule:
    """
    Enumerate Tombstone items (deleted AD objects) in Active Directory.

    Module by Samy-James Carnet (@kronos0x1)
    """

    name = "tombstone"
    description = "Enumerate Tombstone (deleted) items in Active Directory"
    supported_protocols = ["ldap"]
    opsec_safe = True
    multiple_hosts = False

    def __init__(self):
        self.context = None
        self.module_options = None
        self.search_filter = None
        self.attributes = None

    def options(self, context, module_options):
        """
        FILTER Enter objectClass to query ex: computer, user, group, organizationalUnit, contact... (default: *)

        ATTRIBUTES Specify attributes to retrieve, comma seperated (default: *)
        """
        if "FILTER" in module_options:
            self.search_filter = module_options["FILTER"]
        else:
            self.search_filter = "*"
        if "ATTRIBUTES" in module_options:
            self.attributes = set(module_options["ATTRIBUTES"].split(","))
        else:
            self.attributes = ["*"]

    def custom_parse_attributes(self, entry):
        """Custom parsing function to handle SearchResultEntry attributes."""
        result = {}
        try:
            for attr in entry['attributes']:
                attr_name = str(attr['type'])
                attr_values = [str(val) for val in attr['vals']]
                result[attr_name] = attr_values[0] if len(attr_values) == 1 else attr_values
        except Exception as e:
            self.context.log.debug(f"Error parsing attributes: {e}")
        return result

    def on_login(self, context, connection):
        # Construct search filter and base DN
        searchFilter = f"(&(objectClass={self.search_filter})(isDeleted=TRUE))"
        print(f"connection domain: {connection.domain}")
        baseDN = f"CN=Deleted Objects,DC={connection.domain.replace('.', ',DC=')}"

        # ShowDeleted Control
        show_deleted = ldapasn1.Control()
        show_deleted['controlType'] = '1.2.840.113556.1.4.417'
        show_deleted['criticality'] = False  # Set to False for compatibility
        show_deleted['controlValue'] = b''

        all_entries = []
        attributes_search = self.attributes

        try:
            # Initialize LDAPConnection with correct baseDN
            context.log.debug(f"Using baseDN: {baseDN}")
            ldap_connection = LDAPConnection('ldap://' + connection.host, baseDN)
            ldap_connection.login(connection.username, connection.password, connection.domain)

            context.log.debug(f"Search Filter={searchFilter}, BaseDN={baseDN}, Attributes={attributes_search}")
            resp = connection.ldap_connection.search(
                searchFilter=searchFilter,
                attributes=attributes_search,
                sizeLimit=0,
                searchControls=[show_deleted],
                perRecordCallback=lambda entry: (
                    context.log.debug(f"Raw entry: {entry}"),
                    context.log.debug(f"Parsed (custom) entry: {self.custom_parse_attributes(entry)}"),
                    all_entries.append(self.custom_parse_attributes(entry))
                ) if isinstance(entry, ldapasn1.SearchResultEntry) else None
            )
            context.log.debug(f"Raw response: {resp}")
            context.log.debug(f"All parsed entries: {all_entries}")

            # Filter out the Deleted Objects container
            filtered_entries = [
                entry for entry in all_entries
                if isinstance(entry, dict) and entry.get('distinguishedName', '') != baseDN
            ]

            if filtered_entries:
                context.log.success(f"Found {len(filtered_entries)} tombstone objects:")
                for entry in filtered_entries:
                    context.log.display(f"DN: {entry.get('distinguishedName', 'N/A')}")
                    for key, value in entry.items():
                        context.log.display(f"{key} : {value}")
            else:
                context.log.info("No tombstone objects found (excluding the Deleted Objects container).")
        except LDAPSearchError as e:
            context.log.fail(f"LDAP search error: {e!s}")
        except Exception as e:
            context.log.fail(f"Unexpected error: {e!s}")
