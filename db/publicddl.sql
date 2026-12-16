-- ============================================================================
-- AUTO-GENERATED FILE -- DO NOT EDIT MANUALLY
-- Source of truth : db/table_definitions.json
-- Generator       : db/Generate-Schema.ps1
-- Drift check     : pwsh ./db/Generate-Schema.ps1 -Check
-- ============================================================================

-- Core snapshot index table
CREATE TABLE IF NOT EXISTS public.systemsnapshots (
    snapshotid SERIAL PRIMARY KEY,
    computername VARCHAR(255),
    snapshottime TIMESTAMP,
    machineuuid VARCHAR(64)
);
CREATE INDEX IF NOT EXISTS idx_systemsnapshots_uuid_time
    ON public.systemsnapshots (machineuuid, snapshottime DESC);

CREATE TABLE IF NOT EXISTS public.computerinfo (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    csname VARCHAR(255),
    csdnshostname VARCHAR(255),
    csdomain VARCHAR(255),
    csmanufacturer VARCHAR(255),
    csmodel VARCHAR(255),
    cspartofdomain BOOLEAN,
    cspcsystemtype VARCHAR(255),
    osname VARCHAR(255),
    ostype VARCHAR(255),
    osversion VARCHAR(255),
    ossystemdrive VARCHAR(255),
    oslastbootuptime TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_computerinfo_snapshotid ON public.computerinfo (snapshotid);

CREATE TABLE IF NOT EXISTS public.diskvolumes (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    uniqueid VARCHAR(255),
    driveletter VARCHAR(255),
    drivetype VARCHAR(255),
    size BIGINT,
    filesystemlabel VARCHAR(255),
    filesystem VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_diskvolumes_snapshotid ON public.diskvolumes (snapshotid);

CREATE TABLE IF NOT EXISTS public.netadapters (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    macaddress VARCHAR(255),
    status VARCHAR(255),
    physicalmediatype VARCHAR(255),
    interfaceindex INTEGER,
    name VARCHAR(255),
    interfacedescription VARCHAR(255),
    connectionspecificsuffix VARCHAR(255),
    registerthisconnectionsaddress BOOLEAN
);
CREATE INDEX IF NOT EXISTS idx_netadapters_snapshotid ON public.netadapters (snapshotid);

CREATE TABLE IF NOT EXISTS public.ipaddresses (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    interfaceindex INTEGER,
    ipaddress VARCHAR(255),
    prefixlength INTEGER,
    addressfamily VARCHAR(255),
    type VARCHAR(255),
    skipassource BOOLEAN,
    validlifetimeticks BIGINT
);
CREATE INDEX IF NOT EXISTS idx_ipaddresses_snapshotid ON public.ipaddresses (snapshotid);

CREATE TABLE IF NOT EXISTS public.dnsservers (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    interfaceindex INTEGER,
    serveraddress VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_dnsservers_snapshotid ON public.dnsservers (snapshotid);

CREATE TABLE IF NOT EXISTS public.dnssearchsuffixes (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    interfaceindex INTEGER,
    suffixsearch VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_dnssearchsuffixes_snapshotid ON public.dnssearchsuffixes (snapshotid);

CREATE TABLE IF NOT EXISTS public.arpcache (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    interfaceindex INTEGER,
    ipaddress VARCHAR(255),
    linklayeraddress VARCHAR(255),
    state VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_arpcache_snapshotid ON public.arpcache (snapshotid);

CREATE TABLE IF NOT EXISTS public.routes (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    interfaceindex INTEGER,
    destinationprefix VARCHAR(255),
    nexthop VARCHAR(255),
    routemetric INTEGER
);
CREATE INDEX IF NOT EXISTS idx_routes_snapshotid ON public.routes (snapshotid);

CREATE TABLE IF NOT EXISTS public.tcpconnections (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    localaddress VARCHAR(255),
    localport INTEGER,
    remoteaddress VARCHAR(255),
    remoteport INTEGER,
    owningprocess INTEGER,
    creationtime TIMESTAMP,
    state VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_tcpconnections_snapshotid ON public.tcpconnections (snapshotid);

CREATE TABLE IF NOT EXISTS public.udpconnections (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    localaddress VARCHAR(255),
    localport INTEGER,
    remoteaddress VARCHAR(255),
    remoteport INTEGER,
    owningprocess INTEGER,
    creationtime TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_udpconnections_snapshotid ON public.udpconnections (snapshotid);

CREATE TABLE IF NOT EXISTS public.processes (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    processname VARCHAR(255),
    username VARCHAR(255),
    creationdate TIMESTAMP,
    parentprocessid INTEGER,
    processid INTEGER,
    commandline TEXT,
    executablepath VARCHAR(2048)
);
CREATE INDEX IF NOT EXISTS idx_processes_snapshotid ON public.processes (snapshotid);

CREATE TABLE IF NOT EXISTS public.users (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    name VARCHAR(255),
    enabled BOOLEAN,
    lastlogon TIMESTAMP,
    passwordlastset TIMESTAMP,
    principalsource VARCHAR(255),
    sid VARCHAR(255),
    uid INTEGER,
    gid INTEGER,
    homedirectory VARCHAR(2048),
    shell VARCHAR(512),
    passwordstatus VARCHAR(255),
    passwordfingerprint VARCHAR(255),
    passwordlocked BOOLEAN
);
CREATE INDEX IF NOT EXISTS idx_users_snapshotid ON public.users (snapshotid);

CREATE TABLE IF NOT EXISTS public.groups (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    name VARCHAR(255),
    sid VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_groups_snapshotid ON public.groups (snapshotid);

CREATE TABLE IF NOT EXISTS public.members (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    usersid VARCHAR(255),
    groupsid VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_members_snapshotid ON public.members (snapshotid);

CREATE TABLE IF NOT EXISTS public.shares (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    name VARCHAR(255),
    path VARCHAR(255),
    scopename VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_shares_snapshotid ON public.shares (snapshotid);

CREATE TABLE IF NOT EXISTS public.autorunsc (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    entrylocation VARCHAR(255),
    entry VARCHAR(255),
    enabled VARCHAR(255),
    category VARCHAR(255),
    profile VARCHAR(255),
    signer VARCHAR(255),
    company VARCHAR(255),
    imagepath VARCHAR(255),
    version VARCHAR(255),
    launchstring VARCHAR(2047),
    md5 VARCHAR(255),
    sha1 VARCHAR(255),
    pesha1 VARCHAR(255),
    pesha256 VARCHAR(255),
    sha256 VARCHAR(255),
    imp VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_autorunsc_snapshotid ON public.autorunsc (snapshotid);

CREATE TABLE IF NOT EXISTS public.userexecutables (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    fullname VARCHAR(2048),
    length INTEGER
);
CREATE INDEX IF NOT EXISTS idx_userexecutables_snapshotid ON public.userexecutables (snapshotid);

CREATE TABLE IF NOT EXISTS public.securityproducts (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    type VARCHAR(255),
    displayname VARCHAR(255),
    instanceguid VARCHAR(255),
    pathtosignedproductexe VARCHAR(2048),
    productstate INTEGER,
    enabled BOOLEAN,
    definitionsuptodate BOOLEAN
);
CREATE INDEX IF NOT EXISTS idx_securityproducts_snapshotid ON public.securityproducts (snapshotid);

CREATE TABLE IF NOT EXISTS public.edrservices (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    servicename VARCHAR(255),
    displayname VARCHAR(255),
    status VARCHAR(255),
    starttype VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_edrservices_snapshotid ON public.edrservices (snapshotid);

CREATE TABLE IF NOT EXISTS public.firewallrules (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    name VARCHAR(255),
    displayname VARCHAR(512),
    direction VARCHAR(255),
    action VARCHAR(255),
    profile VARCHAR(255),
    enabled VARCHAR(255),
    description TEXT
);
CREATE INDEX IF NOT EXISTS idx_firewallrules_snapshotid ON public.firewallrules (snapshotid);

CREATE TABLE IF NOT EXISTS public.loggedonusers (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    username VARCHAR(255),
    sessionname VARCHAR(255),
    sessionid VARCHAR(255),
    state VARCHAR(255),
    idletime VARCHAR(255),
    logontime VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_loggedonusers_snapshotid ON public.loggedonusers (snapshotid);

CREATE TABLE IF NOT EXISTS public.installedapps (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    displayname VARCHAR(512),
    displayversion VARCHAR(255),
    publisher VARCHAR(255),
    installlocation VARCHAR(2048),
    installdate VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_installedapps_snapshotid ON public.installedapps (snapshotid);

CREATE TABLE IF NOT EXISTS public.scheduledtasks (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    taskname VARCHAR(512),
    taskpath VARCHAR(512),
    author VARCHAR(255),
    state VARCHAR(255),
    actions TEXT,
    runas VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_scheduledtasks_snapshotid ON public.scheduledtasks (snapshotid);

CREATE TABLE IF NOT EXISTS public.thirdpartyservices (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    name VARCHAR(255),
    displayname VARCHAR(512),
    state VARCHAR(255),
    startmode VARCHAR(255),
    pathname VARCHAR(2048),
    startname VARCHAR(255),
    company VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_thirdpartyservices_snapshotid ON public.thirdpartyservices (snapshotid);

CREATE TABLE IF NOT EXISTS public.thirdpartydrivers (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    name VARCHAR(255),
    path VARCHAR(2048),
    company VARCHAR(255),
    product VARCHAR(255),
    version VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_thirdpartydrivers_snapshotid ON public.thirdpartydrivers (snapshotid);

CREATE TABLE IF NOT EXISTS public.namedpipes (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    name VARCHAR(512)
);
CREATE INDEX IF NOT EXISTS idx_namedpipes_snapshotid ON public.namedpipes (snapshotid);

CREATE TABLE IF NOT EXISTS public.certificates (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    subject TEXT,
    issuer TEXT,
    notafter TIMESTAMP,
    hasprivatekey BOOLEAN,
    thumbprint VARCHAR(255),
    eku TEXT,
    template VARCHAR(512)
);
CREATE INDEX IF NOT EXISTS idx_certificates_snapshotid ON public.certificates (snapshotid);

CREATE TABLE IF NOT EXISTS public.installedhotfixes (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    hotfixid VARCHAR(255),
    description VARCHAR(255),
    installedon VARCHAR(255),
    installedby VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_installedhotfixes_snapshotid ON public.installedhotfixes (snapshotid);

CREATE TABLE IF NOT EXISTS public.mappeddrives (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    name VARCHAR(255),
    providername VARCHAR(512),
    sessionid VARCHAR(255),
    size BIGINT,
    freespace BIGINT
);
CREATE INDEX IF NOT EXISTS idx_mappeddrives_snapshotid ON public.mappeddrives (snapshotid);

CREATE TABLE IF NOT EXISTS public.servicebinaryacls (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    servicename VARCHAR(255),
    binarypath VARCHAR(2048),
    owner VARCHAR(255),
    sddl TEXT
);
CREATE INDEX IF NOT EXISTS idx_servicebinaryacls_snapshotid ON public.servicebinaryacls (snapshotid);

CREATE TABLE IF NOT EXISTS public.namedpipeacls (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    name VARCHAR(512),
    sddl TEXT
);
CREATE INDEX IF NOT EXISTS idx_namedpipeacls_snapshotid ON public.namedpipeacls (snapshotid);

CREATE TABLE IF NOT EXISTS public.firewallprofiles (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    name VARCHAR(255),
    enabled INTEGER,
    defaultinboundaction INTEGER,
    defaultoutboundaction INTEGER,
    logfilename VARCHAR(512),
    logmaxsizekilobytes INTEGER,
    logallowed INTEGER,
    logblocked INTEGER
);
CREATE INDEX IF NOT EXISTS idx_firewallprofiles_snapshotid ON public.firewallprofiles (snapshotid);

CREATE TABLE IF NOT EXISTS public.winrmsessions (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    owner VARCHAR(255),
    clientip VARCHAR(255),
    shellid VARCHAR(255),
    state VARCHAR(255),
    shellruntime VARCHAR(255),
    shellinactivity VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_winrmsessions_snapshotid ON public.winrmsessions (snapshotid);

CREATE TABLE IF NOT EXISTS public.sshsessions (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    processid INTEGER,
    username VARCHAR(255),
    remoteaddress VARCHAR(255),
    remoteport INTEGER,
    state VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_sshsessions_snapshotid ON public.sshsessions (snapshotid);

CREATE TABLE IF NOT EXISTS public.auditpolicies (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    subcategory VARCHAR(255),
    subcategoryguid VARCHAR(255),
    inclusionsetting VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_auditpolicies_snapshotid ON public.auditpolicies (snapshotid);

CREATE TABLE IF NOT EXISTS public.domainusers (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    name VARCHAR(255),
    samaccountname VARCHAR(255),
    userprincipalname VARCHAR(512),
    enabled BOOLEAN,
    lastlogondate TIMESTAMP,
    passwordlastset TIMESTAMP,
    passwordneverexpires BOOLEAN,
    passwordexpired BOOLEAN,
    lockedout BOOLEAN,
    whencreated TIMESTAMP,
    whenchanged TIMESTAMP,
    description TEXT,
    distinguishedname TEXT,
    memberof TEXT,
    sid VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_domainusers_snapshotid ON public.domainusers (snapshotid);

CREATE TABLE IF NOT EXISTS public.domainserviceaccounts (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    name VARCHAR(255),
    samaccountname VARCHAR(255),
    enabled BOOLEAN,
    whencreated TIMESTAMP,
    distinguishedname TEXT,
    sid VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_domainserviceaccounts_snapshotid ON public.domainserviceaccounts (snapshotid);

CREATE TABLE IF NOT EXISTS public.domaingroups (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    name VARCHAR(255),
    samaccountname VARCHAR(255),
    groupscope VARCHAR(255),
    groupcategory VARCHAR(255),
    whencreated TIMESTAMP,
    description TEXT,
    distinguishedname TEXT,
    sid VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_domaingroups_snapshotid ON public.domaingroups (snapshotid);

CREATE TABLE IF NOT EXISTS public.domaincomputers (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    name VARCHAR(255),
    dnshostname VARCHAR(512),
    enabled BOOLEAN,
    operatingsystem VARCHAR(255),
    operatingsystemversion VARCHAR(255),
    lastlogondate TIMESTAMP,
    whencreated TIMESTAMP,
    ipv4address VARCHAR(255),
    distinguishedname TEXT,
    sid VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_domaincomputers_snapshotid ON public.domaincomputers (snapshotid);

CREATE TABLE IF NOT EXISTS public.domaingroupmemberships (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    groupname VARCHAR(255),
    groupdn TEXT,
    membername VARCHAR(255),
    memberdn TEXT,
    memberobjectclass VARCHAR(255),
    membersid VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_domaingroupmemberships_snapshotid ON public.domaingroupmemberships (snapshotid);

CREATE TABLE IF NOT EXISTS public.gpos (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    displayname VARCHAR(512),
    gpoid VARCHAR(255),
    gpostatus VARCHAR(255),
    creationtime TIMESTAMP,
    modificationtime TIMESTAMP,
    wmifilter VARCHAR(512),
    description TEXT,
    xmlreport TEXT
);
CREATE INDEX IF NOT EXISTS idx_gpos_snapshotid ON public.gpos (snapshotid);

CREATE TABLE IF NOT EXISTS public.environmentvariables (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    name VARCHAR(255),
    value TEXT
);
CREATE INDEX IF NOT EXISTS idx_environmentvariables_snapshotid ON public.environmentvariables (snapshotid);

CREATE TABLE IF NOT EXISTS public.tokenprivileges (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    privilegename VARCHAR(255),
    description VARCHAR(512),
    state VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_tokenprivileges_snapshotid ON public.tokenprivileges (snapshotid);

CREATE TABLE IF NOT EXISTS public.dnscache (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    entry VARCHAR(512),
    recordname VARCHAR(512),
    recordtype INTEGER,
    status INTEGER,
    data VARCHAR(512),
    timetolive INTEGER
);
CREATE INDEX IF NOT EXISTS idx_dnscache_snapshotid ON public.dnscache (snapshotid);

CREATE TABLE IF NOT EXISTS public.savedrdpconnections (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    server VARCHAR(255),
    usernamehint VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_savedrdpconnections_snapshotid ON public.savedrdpconnections (snapshotid);

CREATE TABLE IF NOT EXISTS public.puttysessions (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    sessionname VARCHAR(255),
    hostname VARCHAR(255),
    username VARCHAR(255),
    portnumber INTEGER,
    protocol VARCHAR(255),
    proxyhost VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_puttysessions_snapshotid ON public.puttysessions (snapshotid);

CREATE TABLE IF NOT EXISTS public.wifiprofiles (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    ssid VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_wifiprofiles_snapshotid ON public.wifiprofiles (snapshotid);

CREATE TABLE IF NOT EXISTS public.dpapikeys (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    path VARCHAR(2048),
    name VARCHAR(255),
    lastwritetime TIMESTAMP,
    length BIGINT
);
CREATE INDEX IF NOT EXISTS idx_dpapikeys_snapshotid ON public.dpapikeys (snapshotid);

CREATE TABLE IF NOT EXISTS public.sambackups (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    path VARCHAR(2048),
    size BIGINT,
    lastwritetime TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_sambackups_snapshotid ON public.sambackups (snapshotid);

CREATE TABLE IF NOT EXISTS public.printers (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    name VARCHAR(255),
    drivername VARCHAR(255),
    portname VARCHAR(255),
    shared BOOLEAN,
    published BOOLEAN,
    network BOOLEAN
);
CREATE INDEX IF NOT EXISTS idx_printers_snapshotid ON public.printers (snapshotid);

CREATE TABLE IF NOT EXISTS public.dotnetversions (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    pschildname VARCHAR(255),
    version VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_dotnetversions_snapshotid ON public.dotnetversions (snapshotid);

CREATE TABLE IF NOT EXISTS public.amsiproviders (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    clsid VARCHAR(255),
    dllpath VARCHAR(2048)
);
CREATE INDEX IF NOT EXISTS idx_amsiproviders_snapshotid ON public.amsiproviders (snapshotid);

CREATE TABLE IF NOT EXISTS public.pssessionconfigs (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    plugin VARCHAR(255),
    configxml TEXT
);
CREATE INDEX IF NOT EXISTS idx_pssessionconfigs_snapshotid ON public.pssessionconfigs (snapshotid);

CREATE TABLE IF NOT EXISTS public.taskbinaryacls (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    taskname VARCHAR(512),
    taskpath VARCHAR(512),
    binarypath VARCHAR(2048),
    runas VARCHAR(255),
    owner VARCHAR(255),
    sddl TEXT
);
CREATE INDEX IF NOT EXISTS idx_taskbinaryacls_snapshotid ON public.taskbinaryacls (snapshotid);

CREATE TABLE IF NOT EXISTS public.pathdiracls (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    path VARCHAR(2048),
    owner VARCHAR(255),
    sddl TEXT
);
CREATE INDEX IF NOT EXISTS idx_pathdiracls_snapshotid ON public.pathdiracls (snapshotid);

CREATE TABLE IF NOT EXISTS public.shareacls (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    sharename VARCHAR(255),
    path VARCHAR(2048)
);
CREATE INDEX IF NOT EXISTS idx_shareacls_snapshotid ON public.shareacls (snapshotid);

CREATE TABLE IF NOT EXISTS public.homediracls (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    path VARCHAR(2048),
    owner VARCHAR(255),
    sddl TEXT
);
CREATE INDEX IF NOT EXISTS idx_homediracls_snapshotid ON public.homediracls (snapshotid);

CREATE TABLE IF NOT EXISTS public.wsldistributions (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    distributionname VARCHAR(255),
    basepath VARCHAR(2048),
    state INTEGER,
    defaultuid INTEGER
);
CREATE INDEX IF NOT EXISTS idx_wsldistributions_snapshotid ON public.wsldistributions (snapshotid);

CREATE TABLE IF NOT EXISTS public.defenderstatus (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    amserviceenabled BOOLEAN,
    antispywareenabled BOOLEAN,
    antivirusenabled BOOLEAN,
    behaviormonitorenabled BOOLEAN,
    ioavprotectionenabled BOOLEAN,
    nisenabled BOOLEAN,
    onaccessprotectionenabled BOOLEAN,
    realtimeprotectionenabled BOOLEAN,
    antivirussignaturelastupdated VARCHAR(255),
    antivirussignatureversion VARCHAR(255),
    fullscanage BIGINT,
    quickscanage BIGINT,
    tamperprotectionsource VARCHAR(255),
    amrunningmode VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_defenderstatus_snapshotid ON public.defenderstatus (snapshotid);

CREATE TABLE IF NOT EXISTS public.credentialguardstatus (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    virtualizationbasedsecuritystatus INTEGER,
    securityservicesconfigured TEXT,
    securityservicesrunning TEXT
);
CREATE INDEX IF NOT EXISTS idx_credentialguardstatus_snapshotid ON public.credentialguardstatus (snapshotid);

CREATE TABLE IF NOT EXISTS public.cloudenvironment (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    aws BOOLEAN,
    azure BOOLEAN,
    gcp BOOLEAN
);
CREATE INDEX IF NOT EXISTS idx_cloudenvironment_snapshotid ON public.cloudenvironment (snapshotid);

CREATE TABLE IF NOT EXISTS public.autologon (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    defaultusername VARCHAR(255),
    defaultpassword VARCHAR(255),
    defaultdomainname VARCHAR(255),
    autoadminlogon VARCHAR(255),
    altdefaultusername VARCHAR(255),
    altdefaultdomainname VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_autologon_snapshotid ON public.autologon (snapshotid);

CREATE TABLE IF NOT EXISTS public.alwaysinstallelevated (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    hklm INTEGER,
    hkcu INTEGER
);
CREATE INDEX IF NOT EXISTS idx_alwaysinstallelevated_snapshotid ON public.alwaysinstallelevated (snapshotid);

CREATE TABLE IF NOT EXISTS public.pointandprint (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    restrictdriverinstallationtoadministrators INTEGER,
    nowarningnoelevationoninstall INTEGER,
    updatepromptsettings INTEGER
);
CREATE INDEX IF NOT EXISTS idx_pointandprint_snapshotid ON public.pointandprint (snapshotid);

CREATE TABLE IF NOT EXISTS public.securityoptions (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    section VARCHAR(255),
    settingname VARCHAR(512),
    settingvalue TEXT
);
CREATE INDEX IF NOT EXISTS idx_securityoptions_snapshotid ON public.securityoptions (snapshotid);

CREATE TABLE IF NOT EXISTS public.registryvalues (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    path TEXT,
    valuename VARCHAR(512),
    valuedata TEXT,
    valuekind VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_registryvalues_snapshotid ON public.registryvalues (snapshotid);

CREATE TABLE IF NOT EXISTS public.recentevents (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    category VARCHAR(255),
    timecreated VARCHAR(255),
    eventid INTEGER,
    message TEXT
);
CREATE INDEX IF NOT EXISTS idx_recentevents_snapshotid ON public.recentevents (snapshotid);

CREATE TABLE IF NOT EXISTS public.pshistory (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    username VARCHAR(255),
    path VARCHAR(2048),
    size BIGINT,
    lines TEXT
);
CREATE INDEX IF NOT EXISTS idx_pshistory_snapshotid ON public.pshistory (snapshotid);

CREATE TABLE IF NOT EXISTS public.asrrules (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    enabled INTEGER,
    entrytype VARCHAR(255),
    settingkey VARCHAR(512),
    settingvalue INTEGER
);
CREATE INDEX IF NOT EXISTS idx_asrrules_snapshotid ON public.asrrules (snapshotid);

CREATE TABLE IF NOT EXISTS public.lapsinstalled (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    dllexists BOOLEAN,
    admpwdenabled INTEGER,
    passwordcomplexity INTEGER,
    passwordlength INTEGER,
    passwordagedays INTEGER
);
CREATE INDEX IF NOT EXISTS idx_lapsinstalled_snapshotid ON public.lapsinstalled (snapshotid);

CREATE TABLE IF NOT EXISTS public.applockerpolicy (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    policyxml TEXT
);
CREATE INDEX IF NOT EXISTS idx_applockerpolicy_snapshotid ON public.applockerpolicy (snapshotid);

CREATE TABLE IF NOT EXISTS public.wefconfig (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    configdata TEXT
);
CREATE INDEX IF NOT EXISTS idx_wefconfig_snapshotid ON public.wefconfig (snapshotid);

CREATE TABLE IF NOT EXISTS public.cachedcredentials (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    output TEXT
);
CREATE INDEX IF NOT EXISTS idx_cachedcredentials_snapshotid ON public.cachedcredentials (snapshotid);

CREATE TABLE IF NOT EXISTS public.sysmonconfig (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    hashingalgorithm INTEGER,
    options INTEGER
);
CREATE INDEX IF NOT EXISTS idx_sysmonconfig_snapshotid ON public.sysmonconfig (snapshotid);

CREATE TABLE IF NOT EXISTS public.snapshotmetadata (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    key VARCHAR(255),
    value TEXT
);
CREATE INDEX IF NOT EXISTS idx_snapshotmetadata_snapshotid ON public.snapshotmetadata (snapshotid);

CREATE TABLE IF NOT EXISTS public.persistence (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    type VARCHAR(255),
    name VARCHAR(512),
    state VARCHAR(255),
    source VARCHAR(2048),
    entry TEXT,
    username VARCHAR(255),
    path VARCHAR(2048)
);
CREATE INDEX IF NOT EXISTS idx_persistence_snapshotid ON public.persistence (snapshotid);

CREATE TABLE IF NOT EXISTS public.sshauthorizedkeys (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    username VARCHAR(255),
    keytype VARCHAR(255),
    keyfingerprint TEXT,
    comment VARCHAR(512)
);
CREATE INDEX IF NOT EXISTS idx_sshauthorizedkeys_snapshotid ON public.sshauthorizedkeys (snapshotid);

CREATE TABLE IF NOT EXISTS public.kernelmodules (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    name VARCHAR(255),
    size BIGINT,
    usedbycount VARCHAR(255),
    usedby VARCHAR(512)
);
CREATE INDEX IF NOT EXISTS idx_kernelmodules_snapshotid ON public.kernelmodules (snapshotid);

CREATE TABLE IF NOT EXISTS public.installedpackages (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    name VARCHAR(512),
    version VARCHAR(255),
    manager VARCHAR(255),
    installtime VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_installedpackages_snapshotid ON public.installedpackages (snapshotid);

CREATE TABLE IF NOT EXISTS public.sudoersconfig (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    source VARCHAR(2048),
    entry TEXT
);
CREATE INDEX IF NOT EXISTS idx_sudoersconfig_snapshotid ON public.sudoersconfig (snapshotid);

CREATE TABLE IF NOT EXISTS public.setuidbinaries (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    path VARCHAR(2048),
    permissions VARCHAR(255),
    owner VARCHAR(255),
    groupname VARCHAR(255),
    size BIGINT
);
CREATE INDEX IF NOT EXISTS idx_setuidbinaries_snapshotid ON public.setuidbinaries (snapshotid);

CREATE TABLE IF NOT EXISTS public.dockercontainers (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    containerid VARCHAR(255),
    names VARCHAR(512),
    image VARCHAR(512),
    state VARCHAR(255),
    status VARCHAR(512),
    ports TEXT,
    command TEXT
);
CREATE INDEX IF NOT EXISTS idx_dockercontainers_snapshotid ON public.dockercontainers (snapshotid);

CREATE TABLE IF NOT EXISTS public.filecapabilities (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    path VARCHAR(2048),
    capabilities VARCHAR(512)
);
CREATE INDEX IF NOT EXISTS idx_filecapabilities_snapshotid ON public.filecapabilities (snapshotid);

CREATE TABLE IF NOT EXISTS public.writablecriticalpaths (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    type VARCHAR(255),
    path VARCHAR(2048),
    configfile VARCHAR(2048)
);
CREATE INDEX IF NOT EXISTS idx_writablecriticalpaths_snapshotid ON public.writablecriticalpaths (snapshotid);

CREATE TABLE IF NOT EXISTS public.deletedexecutables (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    pid VARCHAR(255),
    deletedexe VARCHAR(2048),
    commandline TEXT
);
CREATE INDEX IF NOT EXISTS idx_deletedexecutables_snapshotid ON public.deletedexecutables (snapshotid);

CREATE TABLE IF NOT EXISTS public.fstab (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    device VARCHAR(512),
    mountpoint VARCHAR(512),
    fstype VARCHAR(255),
    options TEXT
);
CREATE INDEX IF NOT EXISTS idx_fstab_snapshotid ON public.fstab (snapshotid);

CREATE TABLE IF NOT EXISTS public.dbusservices (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    name VARCHAR(512),
    pid VARCHAR(255),
    process VARCHAR(255),
    username VARCHAR(255),
    session VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_dbusservices_snapshotid ON public.dbusservices (snapshotid);

CREATE TABLE IF NOT EXISTS public.unixsockets (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    state VARCHAR(255),
    path VARCHAR(2048),
    process VARCHAR(512)
);
CREATE INDEX IF NOT EXISTS idx_unixsockets_snapshotid ON public.unixsockets (snapshotid);

CREATE TABLE IF NOT EXISTS public.attacktools (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    name VARCHAR(255),
    path VARCHAR(2048)
);
CREATE INDEX IF NOT EXISTS idx_attacktools_snapshotid ON public.attacktools (snapshotid);

CREATE TABLE IF NOT EXISTS public.sensitiveprocessenvvars (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    pid VARCHAR(255),
    variable VARCHAR(512)
);
CREATE INDEX IF NOT EXISTS idx_sensitiveprocessenvvars_snapshotid ON public.sensitiveprocessenvvars (snapshotid);

CREATE TABLE IF NOT EXISTS public.inetdservices (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    source VARCHAR(2048),
    entry TEXT
);
CREATE INDEX IF NOT EXISTS idx_inetdservices_snapshotid ON public.inetdservices (snapshotid);

CREATE TABLE IF NOT EXISTS public.terminalsessions (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    type VARCHAR(255),
    session TEXT
);
CREATE INDEX IF NOT EXISTS idx_terminalsessions_snapshotid ON public.terminalsessions (snapshotid);

CREATE TABLE IF NOT EXISTS public.sshprivatekeys (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    path VARCHAR(2048),
    size BIGINT,
    mode VARCHAR(255),
    owner VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_sshprivatekeys_snapshotid ON public.sshprivatekeys (snapshotid);

CREATE TABLE IF NOT EXISTS public.interestinghiddenfiles (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    path VARCHAR(2048),
    size BIGINT,
    mode VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_interestinghiddenfiles_snapshotid ON public.interestinghiddenfiles (snapshotid);

CREATE TABLE IF NOT EXISTS public.processbinarypermissions (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    path VARCHAR(2048),
    mode VARCHAR(255),
    uid INTEGER,
    gid INTEGER,
    size BIGINT
);
CREATE INDEX IF NOT EXISTS idx_processbinarypermissions_snapshotid ON public.processbinarypermissions (snapshotid);

CREATE TABLE IF NOT EXISTS public.systemdunitpermissions (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    unit VARCHAR(512),
    path VARCHAR(2048),
    mode VARCHAR(255),
    uid INTEGER,
    gid INTEGER
);
CREATE INDEX IF NOT EXISTS idx_systemdunitpermissions_snapshotid ON public.systemdunitpermissions (snapshotid);

CREATE TABLE IF NOT EXISTS public.cronscriptpermissions (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    path VARCHAR(2048),
    source VARCHAR(2048),
    mode VARCHAR(255),
    uid INTEGER,
    gid INTEGER
);
CREATE INDEX IF NOT EXISTS idx_cronscriptpermissions_snapshotid ON public.cronscriptpermissions (snapshotid);

CREATE TABLE IF NOT EXISTS public.ldsoconfpermissions (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    path VARCHAR(2048),
    configfile VARCHAR(2048),
    mode VARCHAR(255),
    uid INTEGER,
    gid INTEGER
);
CREATE INDEX IF NOT EXISTS idx_ldsoconfpermissions_snapshotid ON public.ldsoconfpermissions (snapshotid);

CREATE TABLE IF NOT EXISTS public.loggedinusers (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    sessiontype VARCHAR(255),
    username VARCHAR(255),
    terminal VARCHAR(255),
    logintime VARCHAR(255),
    source VARCHAR(255),
    remoteaddress VARCHAR(255),
    sessionid VARCHAR(255),
    state VARCHAR(255),
    service VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_loggedinusers_snapshotid ON public.loggedinusers (snapshotid);

CREATE TABLE IF NOT EXISTS public.hostsfile (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    ipaddress VARCHAR(255),
    hostnames TEXT
);
CREATE INDEX IF NOT EXISTS idx_hostsfile_snapshotid ON public.hostsfile (snapshotid);

CREATE TABLE IF NOT EXISTS public.kernelhardening (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    setting VARCHAR(255),
    settingvalue TEXT
);
CREATE INDEX IF NOT EXISTS idx_kernelhardening_snapshotid ON public.kernelhardening (snapshotid);

CREATE TABLE IF NOT EXISTS public.securitymodules (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    module VARCHAR(255),
    status TEXT
);
CREATE INDEX IF NOT EXISTS idx_securitymodules_snapshotid ON public.securitymodules (snapshotid);

CREATE TABLE IF NOT EXISTS public.containerinfo (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    insidecontainer BOOLEAN,
    containertype VARCHAR(255),
    containertools TEXT,
    dockersockets TEXT,
    k8sserviceaccount BOOLEAN
);
CREATE INDEX IF NOT EXISTS idx_containerinfo_snapshotid ON public.containerinfo (snapshotid);

CREATE TABLE IF NOT EXISTS public.sshconfig (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    section VARCHAR(255),
    settingkey VARCHAR(512),
    settingvalue TEXT
);
CREATE INDEX IF NOT EXISTS idx_sshconfig_snapshotid ON public.sshconfig (snapshotid);

CREATE TABLE IF NOT EXISTS public.privilegedgroups (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    groupname VARCHAR(255),
    members TEXT
);
CREATE INDEX IF NOT EXISTS idx_privilegedgroups_snapshotid ON public.privilegedgroups (snapshotid);

CREATE TABLE IF NOT EXISTS public.kerberosconfig (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    settingkey VARCHAR(255),
    settingvalue TEXT
);
CREATE INDEX IF NOT EXISTS idx_kerberosconfig_snapshotid ON public.kerberosconfig (snapshotid);

CREATE TABLE IF NOT EXISTS public.rcommandstrust (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    filepath VARCHAR(2048),
    content TEXT
);
CREATE INDEX IF NOT EXISTS idx_rcommandstrust_snapshotid ON public.rcommandstrust (snapshotid);

CREATE TABLE IF NOT EXISTS public.shellhistory (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    username VARCHAR(255),
    file VARCHAR(2048),
    totallines INTEGER,
    lines TEXT
);
CREATE INDEX IF NOT EXISTS idx_shellhistory_snapshotid ON public.shellhistory (snapshotid);

CREATE TABLE IF NOT EXISTS public.auditconfig (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    settingkey VARCHAR(255),
    settingvalue TEXT
);
CREATE INDEX IF NOT EXISTS idx_auditconfig_snapshotid ON public.auditconfig (snapshotid);

CREATE TABLE IF NOT EXISTS public.pamconfig (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    section VARCHAR(255),
    settingkey VARCHAR(255),
    settingvalue TEXT
);
CREATE INDEX IF NOT EXISTS idx_pamconfig_snapshotid ON public.pamconfig (snapshotid);

CREATE TABLE IF NOT EXISTS public.collectionerrors (
    id SERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_collectionerrors_snapshotid ON public.collectionerrors (snapshotid);

-- Bulk file inventory table (populated via COPY in db/import-to-psql.ps1)
CREATE TABLE IF NOT EXISTS public.fileinventory (
    id BIGSERIAL PRIMARY KEY,
    snapshotid INTEGER REFERENCES public.systemsnapshots(snapshotid) ON DELETE CASCADE,
    fullpath TEXT,
    filename VARCHAR(512),
    fileattributes INTEGER,
    filesize BIGINT DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_fileinventory_snap ON public.fileinventory (snapshotid);
CREATE INDEX IF NOT EXISTS idx_fileinventory_name ON public.fileinventory (filename);

-- Deduplicated autoruns lookup table (maintained by db/schema-migration.sql)
CREATE TABLE IF NOT EXISTS public.unique_autorunsc_signer_path_cmdline (
    id SERIAL PRIMARY KEY,
    signer VARCHAR(255),
    imagepath VARCHAR(255),
    launchstring VARCHAR(2048),
    short_launchstring VARCHAR(255)
);
