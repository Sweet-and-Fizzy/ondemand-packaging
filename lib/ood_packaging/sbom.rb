# frozen_string_literal: true

require 'ood_packaging/utils'
require 'English'
require 'digest'
require 'json'
require 'time'
require 'rake'
require 'rake/file_utils'
require 'shellwords'
require 'tmpdir'
require 'set'

# Assembles, validates, and signs the CycloneDX SBOM for the ondemand package set
class OodPackaging::Sbom
  include OodPackaging::Utils
  include FileUtils

  attr_accessor :build

  def initialize(build:)
    @build = build
  end

  def output_dir
    build.output_dir
  end

  def ondemand_rpm
    @ondemand_rpm ||= build.rpms.find { |rpm| File.basename(rpm) =~ /^ondemand-\d/ }
  end

  # VENDOR is queried on its own newline-separated line rather than appended to the
  # space-joined NAME/VERSION/RELEASE/ARCH line, since an RPM Vendor field is often
  # multi-word (e.g. "Ohio Supercomputer Center") and would break positional split.
  # The literal "\n" here is an rpm --qf directive (rpm expands it to a newline),
  # not a Ruby escape -- hence the single-quoted string.
  # rubocop:disable Style/FormatStringToken -- rpm --qf query format, not a Ruby format string
  RPM_HEADER_QUERY = '%{NAME} %{VERSION} %{RELEASE} %{ARCH}\n%{VENDOR}'
  # rubocop:enable Style/FormatStringToken

  def rpm_header(rpm)
    output = `rpm -qp --qf #{Shellwords.escape(RPM_HEADER_QUERY)} #{Shellwords.escape(rpm)}`
    nvra_line, vendor_line = output.split("\n", 2)
    name, version, release, arch = nvra_line.to_s.strip.split
    { name: name, version: version, release: release, arch: arch, vendor: normalize_vendor(vendor_line) }
  end

  # RPM prints "(none)" for an unset Vendor; treat that (and blank) as no supplier
  # so the SBOM omits the field rather than emitting a junk supplier name.
  def normalize_vendor(vendor)
    vendor = vendor.to_s.strip
    return nil if vendor.empty? || vendor == '(none)'

    vendor
  end

  def package_set
    output = `rpm -qRp #{Shellwords.escape(ondemand_rpm)}`
    output.lines.each_with_object([]) do |line, components|
      name = sibling_name(line)
      next unless name

      rpm = sibling_rpm_path(name)
      next unless rpm

      components << rpm_header(rpm).merge(path: rpm)
    end.uniq { |c| c[:name] }
  end

  # A Requires line is either a version-constrained capability, e.g.
  # "ondemand-nginx >= 1.28.0", or a bare versioned capability name, e.g.
  # "ondemand-gems-4.2.1-1" (no whitespace, version baked into the token).
  # Strip any trailing "-<version>-<release>" so both forms resolve to the
  # same package base name (e.g. "ondemand-gems").
  def sibling_name(line)
    token = line.strip.split(/\s+/, 2).first
    return nil unless token&.start_with?('ondemand-')

    token.sub(/-\d[\w.]*(-[\w.]+)*\z/, '')
  end

  # Real sibling rpm filenames carry their own version/release (e.g.
  # ondemand-nginx-1.28.0-2.p6.1.2.ood4.2.0.el9.x86_64.rpm), so the sibling
  # path must be resolved by glob rather than assumed as "<name>.rpm".
  #
  # output_dir is never cleaned between builds, so more than one version of a
  # sibling can be present. Picking one arbitrarily (e.g. glob.min) would bind
  # the SHA-256 of a STALE artifact into the signed SBOM while the document
  # claims to describe the current package set -- a silent integrity failure.
  # Fail loud instead: the caller must resolve the ambiguity (clean output_dir)
  # rather than ship a mis-bound SBOM. The trailing "-\d" anchor excludes a
  # different package whose name merely prefixes this one (e.g. "ondemand-nginx"
  # must not also match "ondemand-nginx-extras-*").
  def sibling_rpm_path(name)
    candidates = Dir.glob(File.join(output_dir, "#{name}-*.rpm"))
                    .select { |f| File.basename(f) =~ /\A#{Regexp.escape(name)}-\d/ }
    return nil if candidates.empty?

    if candidates.size > 1
      raise "SBOM: multiple #{name} rpms in #{output_dir}, cannot bind a single artifact hash: " \
            "#{candidates.map { |c| File.basename(c) }.sort.join(', ')}"
    end

    candidates.first
  end

  # A fresh mktmpdir per Sbom instance (memoized so repeated calls within one
  # generate! run share the same tree) rather than a fixed, predictable path
  # under output_dir -- avoids collisions/staleness across runs and gives us
  # something safe to fully remove afterwards (see cleanup_extract_dir!).
  def extract_dir
    @extract_dir ||= Dir.mktmpdir('sbom-extract-')
  end

  # rpm2archive (RPM 4.16, el9/el10) has no stdout/output-path option: it
  # always writes "<input>.tar" (with -n, uncompressed) or "<input>.tgz"
  # (gzip'd, without -n) next to the input file. Copy the rpm into
  # extract_dir first so that stray archive file lands in our scratch
  # space rather than output_dir, then extract it there and clean up.
  #
  # Tar traversal note: the tar extracted here is produced by rpm2archive
  # from our own just-built ondemand_rpm (this build's own rpmbuild output,
  # not a third-party/untrusted archive), so path-traversal entries
  # ("../../etc/...") are not an expected threat from this input. extract_dir
  # is itself an mktmpdir (see extract_dir above) that's fully removed after
  # generate! completes (see cleanup_extract_dir!), bounding any accidental
  # writes regardless.
  def extract_payload!
    sh 'mkdir', '-p', extract_dir
    staged_rpm = File.join(extract_dir, File.basename(ondemand_rpm))
    staged_tar = "#{staged_rpm}.tar"
    sh 'cp', ondemand_rpm, staged_rpm
    sh 'rpm2archive', '-n', staged_rpm
    sh 'tar', '-C', extract_dir, '-xf', staged_tar
    sh 'rm', '-f', staged_rpm, staged_tar
  end

  # Removes the full extracted payload tree (not just the staged rpm/tar --
  # extract_payload! already cleans those up). Called from generate!'s
  # ensure block so the tree is removed even when a later step (validate!,
  # sign!) raises.
  def cleanup_extract_dir!
    FileUtils.remove_entry(@extract_dir) if @extract_dir && Dir.exist?(@extract_dir)
    @extract_dir = nil
  end

  # The shipped ondemand rpm bundles several independent app roots (dashboard,
  # myjobs, ood-portal-generator, ...), each with its own lockfile, nested
  # arbitrarily deep under extract_dir -- there is no single top-level
  # Gemfile.lock/package.json. Find every project root and scan each.
  def gemfile_lock_dirs
    Dir.glob(File.join(extract_dir, '**', 'Gemfile.lock')).map { |f| File.dirname(f) }.sort
  end

  # Every non-vendored package.json root, split into those with scan evidence
  # (a lockfile or node_modules -- scannable by cyclonedx-npm) and those without.
  def candidate_package_json_dirs
    Dir.glob(File.join(extract_dir, '**', 'package.json'))
       .reject { |f| f.include?('/node_modules/') }
       .map { |f| File.dirname(f) }
       .uniq
       .sort
  end

  def package_json_dirs
    candidate_package_json_dirs.select { |dir| npm_project_evidence?(dir) }
  end

  # package.json roots skipped for lack of scan evidence (no lockfile, no
  # node_modules). Recorded in the SBOM (see skipped_npm_property) so the
  # document discloses its own blind spots rather than presenting as complete.
  def skipped_npm_dirs
    candidate_package_json_dirs.reject { |dir| npm_project_evidence?(dir) }
                               .map { |dir| relative_to_extract(dir) }
  end

  def relative_to_extract(path)
    rel = path.sub(%r{\A#{Regexp.escape(extract_dir)}/?}, '')
    rel.empty? ? '.' : rel
  end

  # cyclonedx-npm requires either a lockfile or an installed node_modules tree
  # ("evidence") to report anything; without either it exits non-zero with
  # "missing evidence". Some shipped package.json files are vendored static
  # assets (e.g. noVNC, dropped in as a git submodule, never `npm install`ed)
  # with no lockfile and no node_modules -- skip those rather than treating
  # a bare manifest as a scannable npm project.
  def npm_project_evidence?(dir)
    Dir.exist?(File.join(dir, 'node_modules')) ||
      File.exist?(File.join(dir, 'package-lock.json')) ||
      File.exist?(File.join(dir, 'npm-shrinkwrap.json'))
  end

  def app_dependencies
    deps = {}
    deps[:gem] = gem_dependencies unless gemfile_lock_dirs.empty?
    deps[:npm] = npm_dependencies unless package_json_dirs.empty?
    deps[:syft] = syft_dependencies
    deps
  end

  def gem_dependencies
    merge_components(gemfile_lock_dirs.map { |dir| gem_dependencies_for(dir) })
  end

  def gem_dependencies_for(dir)
    # cyclonedx-ruby only ever writes a CycloneDX 1.1 XML document to a real file path
    # (it has no stdout/JSON support), so write it out and convert it to JSON with
    # cyclonedx-cli, the same converter/validator already used elsewhere in this class.
    xml_path = File.join(dir, 'gem-bom.xml')
    json_path = File.join(dir, 'gem-bom.json')
    sh 'cyclonedx-ruby', '-p', dir, '-o', xml_path
    sh 'cyclonedx-cli', 'convert', '--input-file', xml_path, '--output-file', json_path,
       '--input-format', 'xml', '--output-format', 'json'
    document = JSON.parse(File.read(json_path))
    # cyclonedx-cli's XML 1.1 -> JSON conversion emits an always-empty
    # "patentAssertions" array per component, a CycloneDX 1.1-ism with no
    # slot in the 1.6 component schema (additionalProperties: false) --
    # strip it or `cyclonedx-cli validate` rejects the merged document.
    document['components']&.each { |c| c.delete('patentAssertions') }
    document
  end

  def npm_dependencies
    merge_components(package_json_dirs.map { |dir| npm_dependencies_for(dir) })
  end

  def npm_dependencies_for(dir)
    package_json = File.join(dir, 'package.json')
    # Shipped production trees commonly have devDependencies (e.g. jest) stripped
    # from node_modules; `npm ls` (which cyclonedx-npm shells out to) treats that
    # as ELSPROBLEMS and exits non-zero unless told to tolerate it.
    escaped_package_json = Shellwords.escape(package_json)
    JSON.parse(`cyclonedx-npm --ignore-npm-errors --output-format json --output-file - #{escaped_package_json}`)
  end

  def merge_components(documents)
    { 'components' => documents.flat_map { |doc| doc['components'] || [] } }
  end

  def syft_dependencies
    JSON.parse(`syft #{Shellwords.escape(extract_dir)} --select-catalogers "-file" -o cyclonedx-json`)
  end

  # The OOD project as the SBOM's author (NTIA "Author of SBOM Data").
  # metadata.authors entries are CycloneDX organizationalContact objects
  # (name/email/phone only -- no url), so this carries just the name.
  SBOM_AUTHOR = { 'name' => 'Open OnDemand' }.freeze

  # The same project as an organizationalEntity for metadata.manufacturer,
  # which (unlike a contact) does allow a url.
  SBOM_MANUFACTURER = { 'name' => 'Open OnDemand', 'url' => ['https://openondemand.org'] }.freeze

  def merged_document
    subject = rpm_header(ondemand_rpm)
    components = assembled_components
    {
      'bomFormat'    => 'CycloneDX',
      'specVersion'  => '1.6',
      'metadata'     => metadata(subject),
      'components'   => components,
      'dependencies' => dependency_graph(subject, components)
    }
  end

  def metadata(subject)
    meta = {
      'timestamp'    => Time.now.utc.iso8601,
      # generation context: this SBOM is emitted during the package build, but by
      # scanning the finished payload -- an analysis at build time, not a capture
      # of the build graph. "build" is the closest CycloneDX lifecycle phase.
      'lifecycles'   => [{ 'phase' => 'build' }],
      'authors'      => [SBOM_AUTHOR],
      'manufacturer' => SBOM_MANUFACTURER,
      'component'    => subject_component(subject)
    }
    props = skipped_npm_property
    meta['properties'] = props unless props.empty?
    meta
  end

  def subject_component(subject)
    component = {
      'bom-ref' => subject_bom_ref(subject),
      'type'    => 'application',
      'name'    => subject[:name],
      'version' => subject[:version],
      'purl'    => "pkg:rpm/#{subject[:name]}@#{subject[:version]}",
      'hashes'  => [component_hash(ondemand_rpm)]
    }
    add_supplier!(component, subject[:vendor])
    component
  end

  def subject_bom_ref(subject)
    "pkg:rpm/#{subject[:name]}@#{subject[:version]}"
  end

  def assembled_components
    dedupe_components(sibling_components + app_dependency_components)
  end

  # Precedence-aware de-dupe. Independent scans (per-app gem/npm lockfile scans
  # plus syft's file-based cataloging of the same tree) rediscover the same
  # package, and the CycloneDX 1.6 schema rejects duplicate top-level entries.
  # Collapse by purl (else type+name+version), and where a lockfile tool and
  # syft both report a component, keep the lockfile entry as authoritative --
  # but carry over any CPEs syft found (useful for NVD matching) that the
  # lockfile entry lacks. Order of the incoming list sets first-seen; callers
  # pass lockfile sources (gem, npm) before syft.
  def dedupe_components(components)
    by_identity = {}
    components.each do |component|
      key = component['purl'] || [component['type'], component['name'], component['version']]
      if by_identity.key?(key)
        reconcile_duplicate!(by_identity[key], component)
      else
        by_identity[key] = component
      end
    end
    by_identity.values
  end

  # kept = the authoritative (first-seen, lockfile) entry; dup = a later
  # rediscovery (typically syft). Only enrich, never overwrite: pull a CPE
  # across if the kept entry has none.
  def reconcile_duplicate!(kept, dup)
    kept['cpe'] ||= dup['cpe'] if dup['cpe']
    kept
  end

  def sibling_components
    package_set.map do |sibling|
      component = {
        'bom-ref' => "pkg:rpm/#{sibling[:name]}@#{sibling[:version]}",
        'type'    => 'application',
        'name'    => sibling[:name],
        'version' => sibling[:version],
        'purl'    => "pkg:rpm/#{sibling[:name]}@#{sibling[:version]}",
        'hashes'  => [component_hash(sibling[:path])]
      }
      add_supplier!(component, sibling[:vendor])
      tag_source!(component, 'rpm')
      component
    end
  end

  # CycloneDX supplier object (NTIA "Supplier Name"). Omitted entirely when the
  # RPM Vendor field is unset, rather than emitting an empty/placeholder name.
  def add_supplier!(component, vendor)
    component['supplier'] = { 'name' => vendor } if vendor
    component
  end

  # CycloneDX 1.6 component.hashes entry: a hash algorithm/content pair.
  # Used to bind each rpm's own artifact hash into the merged document, so the
  # signed SBOM covers the whole shipped set, not just the umbrella package.
  def component_hash(path)
    { 'alg' => 'SHA-256', 'content' => Digest::SHA256.file(path).hexdigest }
  end

  # Which scanner asserted a component, recorded as a property so a consumer can
  # tell an authoritative lockfile entry from a syft file-catalog guess.
  def tag_source!(component, source)
    props = (component['properties'] ||= [])
    props << { 'name' => 'ood:source', 'value' => source } unless props.any? { |p| p['name'] == 'ood:source' }
    component
  end

  def app_dependency_components
    deps = app_dependencies
    gem_components  = tagged_components(deps[:gem], 'gem-lockfile')
    npm_components  = tagged_components(deps[:npm], 'npm-lockfile')
    syft_components = tagged_components(deps[:syft], 'syft')
    # Lockfile sources first so dedupe_components keeps them as authoritative
    # over syft's rediscovery of the same package.
    gem_components + npm_components + syft_components
  end

  def tagged_components(document, source)
    (document&.fetch('components', []) || []).map do |component|
      normalize_bom_ref!(component) if source == 'syft'
      ensure_bom_ref!(component)
      tag_source!(component, source)
    end
  end

  # syft sets each component's bom-ref (and its dependency-edge refs) to the purl
  # PLUS a "?package-id=<hash>" suffix. dedupe_components keys on the bare purl
  # and keeps the lockfile entry (bare-purl bom-ref) when both report a package,
  # so an un-normalized syft ref would no longer resolve and every syft edge that
  # points at a deduped package would be pruned -- discarding exactly the app
  # dependency tree the graph exists to convey. Normalize syft refs to the bare
  # purl (here for components, in syft_dependency_edges for edges) so the edges
  # survive dedupe and resolve.
  def normalize_bom_ref!(component)
    component['bom-ref'] = normalize_ref(component['bom-ref']) if component['bom-ref']
    component
  end

  def normalize_ref(ref)
    ref&.sub(/\?package-id=.*\z/, '')
  end

  # Every component needs a stable bom-ref to be a target in the dependency
  # graph. cyclonedx-ruby's converted output has none; fall back to the purl
  # (else type+name+version) so nothing is unaddressable.
  def ensure_bom_ref!(component)
    component['bom-ref'] ||= component['purl'] ||
                             [component['type'], component['name'], component['version']].compact.join('@')
    component
  end

  # Top-level CycloneDX dependency graph (NTIA "Dependency Relationships"). The
  # subject rpm dependsOn its siblings (its real rpm-level Requires) plus the
  # ROOTS of the bundled app dependency trees -- not every transitive package.
  # syft's own inter-component edges (normalized to bare-purl refs) supply the
  # depth below those roots, so a component three hops deep in a gem's own tree
  # is not falsely asserted as a direct dependency of ondemand. All refs are
  # pruned to ones that resolve to a component (an unresolved dependency ref
  # fails cyclonedx-cli validate).
  def dependency_graph(subject, components)
    ref_set = components.map { |c| c['bom-ref'] }.compact.to_set
    subject_ref = subject_bom_ref(subject)
    syft_edges = syft_dependency_edges(ref_set, subject_ref)

    edges = [{ 'ref' => subject_ref, 'dependsOn' => subject_direct_refs(components, syft_edges) }]
    edges.concat(syft_edges)
    edges
  end

  # The subject directly contains its rpm siblings and the root of each app
  # dependency tree. A root = a component that is not itself depended on by any
  # other component (i.e. nothing points at it via a syft edge). This keeps the
  # subject's direct-dependency set honest instead of a flat star over all ~500
  # transitive packages.
  def subject_direct_refs(components, syft_edges)
    depended_on = syft_edges.flat_map { |e| e['dependsOn'] }.to_set
    siblings, app = components.partition { |c| c['purl']&.start_with?('pkg:rpm/') }
    sibling_refs = siblings.map { |c| c['bom-ref'] }
    root_app_refs = app.map { |c| c['bom-ref'] }.reject { |ref| depended_on.include?(ref) }
    (sibling_refs + root_app_refs).compact.uniq
  end

  def syft_dependency_edges(ref_set, subject_ref)
    syft_edges = app_dependencies[:syft]&.fetch('dependencies', []) || []
    syft_edges.filter_map { |edge| resolvable_edge(edge, ref_set, subject_ref) }
  end

  # Normalize a syft edge to bare-purl refs and keep only the parts that resolve
  # to a kept component; returns nil if the edge's own ref doesn't resolve.
  def resolvable_edge(edge, ref_set, subject_ref)
    ref = normalize_ref(edge['ref'])
    return nil unless ref_set.include?(ref) && ref != subject_ref

    depends = (edge['dependsOn'] || []).map { |d| normalize_ref(d) }.select { |d| ref_set.include?(d) }
    { 'ref' => ref, 'dependsOn' => depends }
  end

  def skipped_npm_property
    skipped = skipped_npm_dirs
    return [] if skipped.empty?

    # One property per skipped dir so each is individually greppable; a consumer
    # reads these as "packages present in the tree the SBOM does NOT enumerate".
    skipped.map { |dir| { 'name' => 'ood:skipped:npm-no-evidence', 'value' => dir } }
  end

  def bind_artifact_sha!(document)
    sha256 = Digest::SHA256.file(ondemand_rpm).hexdigest
    document['metadata'] ||= {}
    document['metadata']['properties'] ||= []
    document['metadata']['properties'] << { 'name' => 'ood:artifact:sha256', 'value' => sha256 }
    document
  end

  def validate!(path)
    sh 'cyclonedx-cli', 'validate', '--input-file', path, '--fail-on-errors'
  end

  def sign!(path)
    assert_signing_key!
    # Multi-arg sh execs gpg directly (no shell), so $GPG_NAME -- a multi-word
    # key identity in production (e.g. "OnDemand Release Signing Key", see
    # package.rb/gpg_name) -- arrives as one argv token without any quoting,
    # and no value can be shell-interpreted.
    sh 'gpg', '--batch', '--yes', '--passphrase-file', gpg_passphrase,
       '--local-user', ENV.fetch('GPG_NAME', ''),
       '--detach-sign', '--armor', '--output', "#{path}.asc", path
  end

  # Nothing in the build model distinguishes the real release key from a local
  # test key -- both sign cleanly. Surface the resolved key identity, and when
  # OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT is set, hard-fail if the loaded signing
  # key's fingerprint does not match it. Fails CLOSED by default: if no expected
  # fingerprint is pinned, signing is refused unless OOD_PACKAGING_ALLOW_UNPINNED_KEY=1
  # is explicitly set (the prototype/local escape hatch), so a production job that
  # simply forgets to pin does not silently sign with a stray key.
  def assert_signing_key!
    gpg_name = ENV.fetch('GPG_NAME', nil)
    fingerprint = signing_key_fingerprint(gpg_name)
    puts "\tSigning SBOM with key #{gpg_name} (#{fingerprint || 'fingerprint unavailable'})"

    expected = ENV.fetch('OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT', nil)
    if expected.nil? || expected.empty?
      unless ENV['OOD_PACKAGING_ALLOW_UNPINNED_KEY'] == '1'
        raise 'SBOM signing key identity not pinned: set OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT ' \
              'to the release key fingerprint, or OOD_PACKAGING_ALLOW_UNPINNED_KEY=1 to allow an ' \
              'unpinned (e.g. local test) key.'
      end
      warn "\tOOD_PACKAGING_ALLOW_UNPINNED_KEY=1 -- signing with an unpinned key without verifying " \
           'its identity (acceptable for a local test key only).'
      return
    end

    # Compare normalized: `gpg --fingerprint` DISPLAYS the fingerprint space-grouped
    # and operators paste it that way, while the colon-format fpr field we resolve is
    # bare uppercase hex. Without this, a correctly-pinned key whose env value has
    # spaces (or lowercase) is rejected and signing fails -- and the consumer-side
    # verifier already normalizes identically, so an un-normalized producer would
    # refuse to sign a key the verifier would happily accept.
    return if normalize_fingerprint(fingerprint) == normalize_fingerprint(expected)

    raise "SBOM signing key mismatch: expected fingerprint #{expected}, " \
          "loaded key #{gpg_name} is #{fingerprint || 'unresolved'}"
  end

  # Bare uppercase hex, no spaces -- the canonical form for comparing a pasted
  # `gpg --fingerprint` value against the colon-format fpr field.
  def normalize_fingerprint(value)
    value.to_s.delete(' ').upcase
  end

  def signing_key_fingerprint(gpg_name)
    return nil if gpg_name.nil? || gpg_name.empty?

    output = `gpg --batch --with-colons --fingerprint #{Shellwords.escape(gpg_name)} 2>/dev/null`
    line = output.lines.find { |l| l.start_with?('fpr:') }
    line&.split(':')&.at(9)
  end

  def sbom_filename
    subject = rpm_header(ondemand_rpm)
    "#{subject[:name]}-#{subject[:version]}-#{subject[:release]}.#{subject[:arch]}.cdx.json"
  end

  def sbom_path
    File.join(output_dir, sbom_filename)
  end

  def generate!(sign: true)
    extract_payload!
    document = bind_artifact_sha!(merged_document)
    path = sbom_path
    File.write(path, JSON.pretty_generate(document))
    validate!(path)
    sign!(path) if sign
    path
  ensure
    cleanup_extract_dir!
  end
end
