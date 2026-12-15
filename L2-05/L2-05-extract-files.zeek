# L2-05 : Network forensics - offline file carving from a PCAP with Zeek (ANL01).
#
# Extracts only file types an analyst usually wants (archives, executables, documents, scripts) from
# CLEAR-TEXT protocols Zeek can reassemble (HTTP, FTP data, SMB, SMTP). Nothing inside TLS can be carved
# without the session keys. Every extracted file is also hashed (files.log: md5, sha1, sha256).
#
# Run on ANL01 in an EMPTY case work folder, on a COPY of the PCAP (never on so01):
#   mkdir -p /cases/INC-2027-005/work/carve && cd /cases/INC-2027-005/work/carve
#   /opt/zeek/bin/zeek -C -r ../l205-srv-lnx01.pcap /cases/tools/L2-05-extract-files.zeek
#   ls -l extract_files/ ; jq -c '{fuid,mime_type,seen_bytes,total_bytes,missing_bytes,sha256,extracted}' files.log
#
#   -C : ignore bad checksums. PCAP from a mirror/SPAN often has checksum errors caused by NIC offload;
#        without -C Zeek may drop those packets and the carve comes back empty or partial.
#
# SAFETY: extracted files may be live malware. Do not open or execute them on ANL01.
#   - folder is chmod 700, files are written read-only below
#   - hash and identify with `sha256sum` and `file` only; static/dynamic analysis belongs to the isolated
#     malware-analysis network of chapter L2-07 (REMnux, FLARE-VM), with snapshots
#   - keep carved files out of shared folders and backups of the case that leave the analysis host
#
# Written for Zeek 8.0 LTS (the version in Security Onion 2.4.211). The extract and hash scripts and
# FileExtract::prefix / FileExtract::default_limit are documented for current Zeek; mime type names come from
# Zeek's own file signatures and can differ from libmagic ("application/x-gzip" vs "application/gzip"):
# both spellings are listed. Not executed by the author.

@load base/files/extract
@load frameworks/files/hash-all-files

redef FileExtract::prefix = "./extract_files/";
redef FileExtract::default_limit = 209715200;   # 200 MB per file; 0 would mean "no limit"

module L205;

export {
    const wanted_mimes: set[string] = {
        "application/x-dosexec", "application/x-executable", "application/x-elf",
        "application/x-sharedlib", "application/x-mach-o-executable",
        "application/zip", "application/x-gzip", "application/gzip", "application/x-tar",
        "application/x-7z-compressed", "application/x-rar", "application/vnd.rar",
        "application/pdf", "application/msword", "application/vnd.ms-excel",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/x-iso9660-image", "application/x-shellscript", "text/x-shellscript",
        "text/x-python", "text/x-perl", "application/x-python"
    } &redef;
}

event file_sniff(f: fa_file, meta: fa_metadata)
    {
    if ( ! meta?$mime_type )
        return;
    if ( meta$mime_type !in L205::wanted_mimes )
        return;
    # name: <source>-<fuid>.bin -> the fuid joins the file back to files.log and, via uid, to conn.log/http.log
    local fname = fmt("%s-%s.bin", f$source, f$id);
    Files::add_analyzer(f, Files::ANALYZER_EXTRACT, [$extract_filename=fname]);
    }
