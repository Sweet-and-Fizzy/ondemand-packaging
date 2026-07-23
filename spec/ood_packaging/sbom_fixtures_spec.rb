# frozen_string_literal: true

require 'spec_helper'
require 'tmpdir'
require 'json'
require 'shellwords'
require 'English'

# Fixture-driven specs: real captured tool output (spec/fixtures/sbom/) is fed in at the
# shell-out boundary (only the raw command output is stubbed) so the REAL Ruby parsing,
# merge, dedupe, and validation logic in OodPackaging::Sbom runs against real data. This
# is the fix for the earlier tautological specs -- no made-up command strings, no
# hand-crafted "friendly" fixtures.
describe OodPackaging::Sbom do
  let(:fixtures_dir) { File.expand_path('../fixtures/sbom', __dir__) }
  let(:tmp) { Dir.mktmpdir }
  let(:output_dir) { File.join(tmp, 'output') }
  let(:arch) { 'x86_64' }
  let(:ondemand_rpm) { File.join(output_dir, "ondemand-4.2.1-1.el9.#{arch}.rpm") }
  let(:build) { instance_double(OodPackaging::Build) }
  let(:sbom) { described_class.new(build: build) }

  def fixture(name)
    File.read(File.join(fixtures_dir, name))
  end

  def fixture_json(name)
    JSON.parse(fixture(name))
  end

  # The exact `rpm -qp --qf ...` command rpm_header shells out for a given rpm,
  # built from the class's own query constant so a change to the query format
  # updates the stubs in lockstep rather than drifting.
  def rpm_header_command(rpm)
    "rpm -qp --qf #{Shellwords.escape(OodPackaging::Sbom::RPM_HEADER_QUERY)} #{Shellwords.escape(rpm)}"
  end

  before do
    FileUtils.mkdir_p(output_dir)
    FileUtils.touch(ondemand_rpm)
    allow(build).to receive(:output_dir).and_return(output_dir)
    allow(build).to receive(:rpms).and_return([ondemand_rpm])
  end

  after do
    FileUtils.remove_entry(tmp)
  end

  describe 'rpm -qRp parsing (package_set) against real rpm_requires_output.txt' do
    # rpm_sibling_headers.json maps each real sibling rpm filename to the exact
    # "NAME VERSION RELEASE ARCH" string `rpm -qp --qf` would print for it -- keyed
    # together with the expected base name so the fixture drives both the Requires-line
    # parsing (sibling_name) and the per-sibling header resolution (rpm_header).
    let(:sibling_headers) { fixture_json('rpm_sibling_headers.json') }

    before do
      # Only the raw shell-out is stubbed: the real rpm -qRp output captured for the
      # ondemand.spec Requires list, including the versioned-capability-name quirk
      # ("ondemand-gems-4.2.1-1", no whitespace, version baked into the token).
      allow(sbom).to receive(:`).with("rpm -qRp #{Shellwords.escape(ondemand_rpm)}")
                                .and_return(fixture('rpm_requires_output.txt'))

      # sibling_rpm_path resolves the real glob'd filename on disk, and rpm_header shells
      # out per-sibling -- create each real sibling rpm file and stub only its header
      # shell-out to return the real captured header line for that file.
      sibling_headers.each do |filename, header_line|
        rpm_path = File.join(output_dir, filename)
        FileUtils.touch(rpm_path)
        allow(sbom).to receive(:`)
          .with(rpm_header_command(rpm_path))
          .and_return(header_line)
      end
    end

    it 'extracts exactly the 7 real ondemand-* siblings from the Requires list' do
      names = sbom.package_set.map { |c| c[:name] }
      expect(names).to contain_exactly(
        'ondemand-apache', 'ondemand-gems', 'ondemand-nginx', 'ondemand-nodejs',
        'ondemand-passenger', 'ondemand-ruby', 'ondemand-runtime'
      )
    end

    it 'ignores every non-ondemand Requires entry (cronie, rpmlib(...), /bin/sh, ...)' do
      names = sbom.package_set.map { |c| c[:name] }
      expect(names).to all(start_with('ondemand-'))
    end

    it 'correctly resolves the bare versioned-capability-name form ' \
       '("ondemand-gems-4.2.1-1", no whitespace) to base name ondemand-gems at version 4.2.1' do
      gems = sbom.package_set.find { |c| c[:name] == 'ondemand-gems' }
      expect(gems).not_to be_nil
      expect(gems[:version]).to eq('4.2.1')
    end

    it 'resolves each sibling version/release/arch from its own real rpm header, ' \
       'not the Requires version constraint' do
      nginx = sbom.package_set.find { |c| c[:name] == 'ondemand-nginx' }
      expect(nginx).to include(version: '1.28.0', release: '2.p6.1.2.ood4.2.0.el9', arch: 'x86_64')
    end

    it 'carries the resolved real sibling rpm path alongside each header' do
      passenger = sbom.package_set.find { |c| c[:name] == 'ondemand-passenger' }
      expect(passenger[:path]).to eq(File.join(output_dir, 'ondemand-passenger-6.1.2-1.ood4.2.0.el9.x86_64.rpm'))
    end
  end

  describe 'tool-invocation methods (gem/npm/syft) against real captured tool output' do
    # This block drives the REAL app_dependencies -> gem_dependencies_for /
    # npm_dependencies_for / syft_dependencies chain -- the exact methods whose
    # cyclonedx-ruby/cyclonedx-cli/cyclonedx-npm/syft flag-and-output-format
    # assumptions caused the original bug class. Only the tool shell-outs are
    # stubbed (to write/return the captured fixtures); the real project-root
    # discovery (gemfile_lock_dirs/package_json_dirs/npm_project_evidence?), the
    # real XML->JSON conversion read, the real patentAssertions strip, and the
    # real JSON.parse all run. Nothing here re-implements the code under test.
    let(:extract_root) { File.join(tmp, 'extract') }
    let(:gem_app_dir) { File.join(extract_root, 'apps', 'dashboard') }
    let(:npm_app_dir) { File.join(extract_root, 'apps', 'dashboard', 'client') }

    before do
      # A real extracted tree: one gem project root (Gemfile.lock present) and one
      # npm project root (package.json + package-lock.json, so npm_project_evidence?
      # is satisfied). These are real files on disk so the real Dir.glob discovery runs.
      FileUtils.mkdir_p(gem_app_dir)
      FileUtils.mkdir_p(npm_app_dir)
      File.write(File.join(gem_app_dir, 'Gemfile.lock'), "GEM\n  remote: https://rubygems.org/\n")
      File.write(File.join(npm_app_dir, 'package.json'), '{"name":"dashboard-client","version":"1.0.0"}')
      File.write(File.join(npm_app_dir, 'package-lock.json'), '{"lockfileVersion":3}')
      allow(sbom).to receive(:extract_dir).and_return(extract_root)

      # cyclonedx-ruby writes CycloneDX 1.1 XML to the given -o path (no stdout);
      # emit the real captured XML there so cyclonedx-cli's real conversion input exists.
      xml_path = File.join(gem_app_dir, 'gem-bom.xml')
      json_path = File.join(gem_app_dir, 'gem-bom.json')
      allow(sbom).to receive(:sh).with('cyclonedx-ruby', '-p', gem_app_dir, '-o', xml_path) do
        File.write(xml_path, fixture('cyclonedx_ruby_output.xml'))
      end
      # cyclonedx-cli converts that XML file into a JSON file; emit the real captured
      # converted JSON (patentAssertions arrays intact) so the REAL strip has work to do.
      allow(sbom).to receive(:sh).with(
        'cyclonedx-cli', 'convert', '--input-file', xml_path, '--output-file', json_path,
        '--input-format', 'xml', '--output-format', 'json'
      ) do
        File.write(json_path, fixture('cyclonedx_ruby_converted.json'))
      end

      # cyclonedx-npm and syft both write CycloneDX JSON to stdout (backtick).
      escaped_pkg_json = Shellwords.escape(File.join(npm_app_dir, 'package.json'))
      allow(sbom).to receive(:`)
        .with("cyclonedx-npm --ignore-npm-errors --output-format json --output-file - #{escaped_pkg_json}")
        .and_return(fixture('cyclonedx_npm_output.json'))
      allow(sbom).to receive(:`)
        .with("syft #{Shellwords.escape(extract_root)} --select-catalogers \"-file\" -o cyclonedx-json")
        .and_return(fixture('syft_tree_scan.json'))
    end

    it 'discovers the real gem and npm project roots by globbing the extracted tree' do
      expect(sbom.gemfile_lock_dirs).to eq([gem_app_dir])
      expect(sbom.package_json_dirs).to eq([npm_app_dir])
    end

    it 'runs cyclonedx-ruby -> cyclonedx-cli conversion for real and parses the converted gem components' do
      gems = sbom.app_dependencies[:gem]['components']
      expect(gems.map { |c| c['purl'] }).to include('pkg:gem/rspec-core@3.9.0', 'pkg:gem/bcrypt@3.1.22')
    end

    it 'strips the schema-incompatible patentAssertions field in gem_dependencies_for ITSELF ' \
       '(not in the test) -- the captured converted fixture carries patentAssertions on every component' do
      # Guard: prove the fixture genuinely still has the field the code must remove, so this
      # test would fail if the real strip at sbom.rb were removed (the mutation the earlier
      # tautological test survived).
      raw = fixture_json('cyclonedx_ruby_converted.json')
      expect(raw['components']).to all(have_key('patentAssertions'))

      gems = sbom.app_dependencies[:gem]['components']
      expect(gems).not_to be_empty
      expect(gems).to all(satisfy { |c| !c.key?('patentAssertions') })
    end

    it 'runs cyclonedx-npm for real and parses the npm components' do
      npm = sbom.app_dependencies[:npm]['components']
      expect(npm.map { |c| c['purl'] }).to include('pkg:npm/express@5.2.1')
    end

    it 'runs syft for real and parses the file-cataloged components' do
      syft = sbom.app_dependencies[:syft]['components']
      expect(syft.map { |c| c['purl'] }).to include('pkg:gem/abbrev@0.1.2')
    end
  end

  describe 'npm evidence gating and skip disclosure (real extracted tree)' do
    let(:extract_root) { File.join(tmp, 'extract') }
    let(:scannable_dir) { File.join(extract_root, 'apps', 'dashboard', 'client') }
    let(:vendored_dir)  { File.join(extract_root, 'apps', 'dashboard', 'public', 'novnc') }

    before do
      FileUtils.mkdir_p(scannable_dir)
      FileUtils.mkdir_p(vendored_dir)
      # scannable: package.json + lockfile (evidence present)
      File.write(File.join(scannable_dir, 'package.json'), '{"name":"client","version":"1.0.0"}')
      File.write(File.join(scannable_dir, 'package-lock.json'), '{"lockfileVersion":3}')
      # vendored: bare package.json, no lockfile, no node_modules (no evidence)
      File.write(File.join(vendored_dir, 'package.json'), '{"name":"novnc","version":"1.4.0"}')
      allow(sbom).to receive(:extract_dir).and_return(extract_root)
    end

    it 'scans only the npm project with evidence and skips the vendored one' do
      expect(sbom.package_json_dirs).to eq([scannable_dir])
    end

    it 'records the skipped vendored project (relative to the extract root) for disclosure' do
      expect(sbom.skipped_npm_dirs).to eq(['apps/dashboard/public/novnc'])
    end

    it 'emits an ood:skipped:npm-no-evidence property so the SBOM discloses its blind spot' do
      # Drive the real metadata assembly (no syft/rpm work needed for this assertion).
      allow(sbom).to receive(:package_set).and_return([])
      skipped = sbom.skipped_npm_property
      expect(skipped).to include('name' => 'ood:skipped:npm-no-evidence', 'value' => 'apps/dashboard/public/novnc')
    end
  end

  describe 'sibling_rpm_path fails loud on ambiguous (stale) sibling versions' do
    it 'raises rather than silently binding one of two versions of a sibling present in output_dir' do
      FileUtils.touch(File.join(output_dir, 'ondemand-nginx-1.28.0-2.el9.x86_64.rpm'))
      FileUtils.touch(File.join(output_dir, 'ondemand-nginx-1.27.0-1.el9.x86_64.rpm'))
      expect { sbom.sibling_rpm_path('ondemand-nginx') }
        .to raise_error(/multiple ondemand-nginx rpms/)
    end

    it 'returns the single matching rpm when exactly one version is present' do
      only = File.join(output_dir, 'ondemand-nginx-1.28.0-2.el9.x86_64.rpm')
      FileUtils.touch(only)
      expect(sbom.sibling_rpm_path('ondemand-nginx')).to eq(only)
    end

    it 'does not match a different package that merely prefixes this name' do
      # ondemand-nginx must not resolve to ondemand-nginx-extras-*.
      FileUtils.touch(File.join(output_dir, 'ondemand-nginx-extras-1.0.0-1.el9.x86_64.rpm'))
      expect(sbom.sibling_rpm_path('ondemand-nginx')).to be_nil
    end
  end

  describe 'precedence-aware dedupe (lockfile authoritative, syft enriches CPE)' do
    it 'keeps the first (lockfile) entry on a purl collision but carries over a syft-only CPE' do
      lockfile_entry = { 'type' => 'library', 'name' => 'rails', 'version' => '7.2.3',
                         'purl' => 'pkg:gem/rails@7.2.3',
                         'properties' => [{ 'name' => 'ood:source', 'value' => 'gem-lockfile' }] }
      syft_entry = { 'type' => 'library', 'name' => 'rails', 'version' => '7.2.3',
                     'purl' => 'pkg:gem/rails@7.2.3', 'cpe' => 'cpe:2.3:a:rails:rails:7.2.3:*:*:*:*:*:*:*',
                     'properties' => [{ 'name' => 'ood:source', 'value' => 'syft' }] }
      merged = sbom.dedupe_components([lockfile_entry, syft_entry])
      expect(merged.size).to eq(1)
      kept = merged.first
      expect(kept.dig('properties', 0, 'value')).to eq('gem-lockfile')
      expect(kept['cpe']).to eq('cpe:2.3:a:rails:rails:7.2.3:*:*:*:*:*:*:*')
    end
  end

  describe 'merge/assembly against real cyclonedx-ruby, cyclonedx-npm, syft, and rpm header fixtures' do
    let(:sibling_headers) { fixture_json('rpm_sibling_headers.json') }
    let(:gem_document) { fixture_json('cyclonedx_ruby_converted.json') }
    let(:npm_document) { fixture_json('cyclonedx_npm_output.json') }
    let(:syft_document) { fixture_json('syft_tree_scan.json') }

    before do
      # rpm_header for the top-level ondemand subject: real captured header line.
      allow(sbom).to receive(:`)
        .with(rpm_header_command(ondemand_rpm))
        .and_return(fixture('rpm_header_ondemand.txt'))

      # Real sibling rpms on disk (so component_hash can sha256 real bytes) with real
      # per-sibling headers -- drives the REAL sibling_components/package_set path via
      # the real rpm -qRp Requires fixture, exactly as in the parsing block above.
      allow(sbom).to receive(:`).with("rpm -qRp #{Shellwords.escape(ondemand_rpm)}")
                                .and_return(fixture('rpm_requires_output.txt'))
      sibling_headers.each do |filename, header_line|
        rpm_path = File.join(output_dir, filename)
        File.write(rpm_path, "real bytes for #{filename}")
        allow(sbom).to receive(:`)
          .with(rpm_header_command(rpm_path))
          .and_return(header_line)
      end

      # app_dependencies is the seam where the three independent tool scans (gem, npm,
      # syft) get combined. This block's job is the merge/dedupe/assembly logic, so it
      # stubs at that seam with the real parsed fixture documents. The real per-tool
      # invocation + patentAssertions-strip path (gem_dependencies_for etc.) is covered
      # separately by the "tool-invocation methods" block above -- so here we feed the
      # gem document already stripped, matching what that real path produces, to keep
      # this block focused on assembly without re-asserting the strip.
      stripped_gem_document = gem_document.dup.tap do |doc|
        doc['components'] = doc['components'].map { |c| c.reject { |k, _| k == 'patentAssertions' } }
      end
      allow(sbom).to receive(:app_dependencies).and_return(
        gem:  sbom.merge_components([stripped_gem_document]),
        npm:  sbom.merge_components([npm_document]),
        syft: sbom.merge_components([syft_document])
      )
    end

    it 'assembles a document whose metadata.component subject is the real ondemand rpm header' do
      doc = sbom.merged_document
      expect(doc['metadata']['component']).to include('name' => 'ondemand', 'version' => '4.2.1')
    end

    it 'nests the real 7 ondemand-* siblings as top-level components' do
      doc = sbom.merged_document
      sibling_names = doc['components'].select { |c| c['name']&.start_with?('ondemand-') }.map { |c| c['name'] }
      expect(sibling_names).to contain_exactly(
        'ondemand-apache', 'ondemand-gems', 'ondemand-nginx', 'ondemand-nodejs',
        'ondemand-passenger', 'ondemand-ruby', 'ondemand-runtime'
      )
    end

    it 'nests the real gem-scanned components (from cyclonedx-ruby XML->JSON conversion) with purls' do
      # The patentAssertions strip itself is verified in the "tool-invocation methods"
      # block, which drives gem_dependencies_for for real. Here app_dependencies is
      # stubbed at the merge seam, so this only asserts merge/assembly, not the strip.
      doc = sbom.merged_document
      rspec_core = doc['components'].find { |c| c['name'] == 'rspec-core' }
      expect(rspec_core).to include('purl' => 'pkg:gem/rspec-core@3.9.0')
    end

    it 'nests the real npm-scanned components (from real cyclonedx-npm output) with purls' do
      doc = sbom.merged_document
      express = doc['components'].find { |c| c['name'] == 'express' }
      expect(express).to include('purl' => 'pkg:npm/express@5.2.1')
    end

    it 'nests the real syft-scanned components (file-based cataloging) with purls' do
      doc = sbom.merged_document
      abbrev = doc['components'].find { |c| c['name'] == 'abbrev' }
      expect(abbrev).to include('purl' => 'pkg:gem/abbrev@0.1.2')
    end

    it 'assembles no duplicate components across the real gem/npm/syft/sibling sources ' \
       '(none of the captured fixtures happen to overlap by purl)' do
      doc = sbom.merged_document
      purls = doc['components'].map { |c| c['purl'] }.compact
      expect(purls.uniq.size).to eq(purls.size)
    end

    context 'when a real component is independently rediscovered by two of the real sources' do
      # The captured fixtures don't happen to overlap (different scan scopes), so this
      # deliberately re-injects one real syft-reported component (abbrev, exactly as
      # syft emitted it) into the gem-scan source too, mirroring the real-world case
      # where syft's file-based cataloging rediscovers a package cyclonedx-ruby already
      # reported -- proving dedupe_components actually collapses it on real component
      # shape/keys, not a hand-crafted duplicate.
      let(:rediscovered_abbrev) { syft_document['components'].find { |c| c['name'] == 'abbrev' } }

      before do
        allow(sbom).to receive(:app_dependencies).and_return(
          gem:  sbom.merge_components([{ 'components' => [rediscovered_abbrev] }]),
          npm:  sbom.merge_components([npm_document]),
          syft: sbom.merge_components([syft_document])
        )
      end

      it 'de-duplicates by purl, keeping a single abbrev entry' do
        doc = sbom.merged_document
        abbrev_entries = doc['components'].select { |c| c['name'] == 'abbrev' }
        expect(abbrev_entries.size).to eq(1)
      end
    end

    describe 'artifact binding (the F1 invariant)' do
      # The whole security purpose of the SBOM is that ood:artifact:sha256 matches
      # the bytes that actually ship. In production those bytes are the SIGNED rpm
      # (run! signs before generating -- build.rb), so this asserts the property
      # bind_artifact_sha! records is the SHA-256 of the rpm file EXACTLY as it is
      # on disk when hashed. Regressing that (e.g. hashing a stale/pre-mutation
      # copy) breaks this test, independent of the run! call-ordering assertion.
      it 'binds ood:artifact:sha256 to the actual on-disk bytes of the ondemand rpm' do
        File.write(ondemand_rpm, 'signed rpm bytes (post rpmsign --addsign)')
        expected = Digest::SHA256.file(ondemand_rpm).hexdigest

        bound = sbom.bind_artifact_sha!(sbom.merged_document)
        prop = bound['metadata']['properties'].find { |p| p['name'] == 'ood:artifact:sha256' }
        expect(prop['value']).to eq(expected)
      end

      it 'reflects a change to the rpm bytes (proves it hashes the file, not a constant)' do
        File.write(ondemand_rpm, 'bytes A')
        a = sbom.bind_artifact_sha!(sbom.merged_document)['metadata']['properties']
                .find { |p| p['name'] == 'ood:artifact:sha256' }['value']
        File.write(ondemand_rpm, 'bytes B (as if re-signed)')
        b = sbom.bind_artifact_sha!(sbom.merged_document)['metadata']['properties']
                .find { |p| p['name'] == 'ood:artifact:sha256' }['value']
        expect(a).not_to eq(b)
      end
    end

    describe 'NTIA elements, provenance, dependency graph, and skip disclosure' do
      # This block keeps syft's FULL document (with its dependencies graph) at the
      # app_dependencies seam -- the merge-block's before stub drops it via
      # merge_components, but the dependency-graph carry-through needs it.
      before do
        allow(sbom).to receive(:app_dependencies).and_return(
          gem:  { 'components' => gem_document['components'].map { |c| c.reject { |k, _| k == 'patentAssertions' } } },
          npm:  npm_document,
          syft: syft_document
        )
      end

      it 'records the OOD project as the SBOM author (NTIA Author of SBOM Data)' do
        authors = sbom.merged_document['metadata']['authors']
        expect(authors).to include('name' => 'Open OnDemand')
      end

      it 'labels the generation context via metadata.lifecycles (CISA build phase)' do
        expect(sbom.merged_document['metadata']['lifecycles']).to eq([{ 'phase' => 'build' }])
      end

      it 'sets each sibling supplier from the real RPM Vendor field (NTIA Supplier Name)' do
        nginx = sbom.merged_document['components'].find { |c| c['name'] == 'ondemand-nginx' }
        expect(nginx['supplier']).to eq('name' => 'Ohio Supercomputer Center')
      end

      it 'sets the subject supplier from the real RPM Vendor field' do
        subject = sbom.merged_document['metadata']['component']
        expect(subject['supplier']).to eq('name' => 'Ohio Supercomputer Center')
      end

      it 'binds the subject rpm hash in the CycloneDX-native metadata.component.hashes ' \
         '(not only the bespoke property)' do
        subject = sbom.merged_document['metadata']['component']
        expected = Digest::SHA256.file(ondemand_rpm).hexdigest
        expect(subject['hashes']).to include('alg' => 'SHA-256', 'content' => expected)
      end

      it 'tags each component with the scanner that asserted it (ood:source provenance)' do
        doc = sbom.merged_document
        gem_component = doc['components'].find { |c| c['name'] == 'rspec-core' }
        syft_component = doc['components'].find { |c| c['name'] == 'abbrev' }
        sibling = doc['components'].find { |c| c['name'] == 'ondemand-nginx' }
        expect(source_of(gem_component)).to eq('gem-lockfile')
        expect(source_of(syft_component)).to eq('syft')
        expect(source_of(sibling)).to eq('rpm')
      end

      it 'emits a top-level dependency graph whose subject dependsOn its siblings and the ' \
         'app-tree ROOTS, not every transitive package (an honest direct-dependency set)' do
        doc = sbom.merged_document
        subject_ref = doc['metadata']['component']['bom-ref']
        edge = doc['dependencies'].find { |e| e['ref'] == subject_ref }

        # Every rpm sibling is a direct dependency of the subject.
        sibling_refs = doc['components'].select { |c| c['purl']&.start_with?('pkg:rpm/') }
                                        .map { |c| c['bom-ref'] }
        expect(edge['dependsOn']).to include(*sibling_refs)

        # A package that another component depends on (a transitive dep) must NOT be a
        # direct dependency of the subject. actioncable is depended on by actionmailbox
        # in the syft fixture, so it is not a root.
        actioncable_ref = doc['components'].find { |c| c['name'] == 'actioncable' }['bom-ref']
        expect(edge['dependsOn']).not_to include(actioncable_ref)
      end

      it 'carries through syft inter-component dependency edges whose refs resolve to components' do
        doc = sbom.merged_document
        # actionmailbox -> actioncable is a real, internally-consistent edge in the
        # syft fixture referencing two components that survive into the merged doc.
        am = doc['components'].find { |c| c['name'] == 'actionmailbox' }['bom-ref']
        ac = doc['components'].find { |c| c['name'] == 'actioncable' }['bom-ref']
        edge = doc['dependencies'].find { |e| e['ref'] == am }
        expect(edge['dependsOn']).to include(ac)
      end

      it 'keeps a syft edge that points at a package ALSO reported by a lockfile ' \
         '(purl collision): normalize_ref strips syft\'s ?package-id= so the edge ' \
         'resolves to the deduped bare-purl bom-ref instead of being pruned' do
        # rake is reported by BOTH the gem lockfile (bare-purl bom-ref) and syft
        # (?package-id= bom-ref). dedupe keeps the lockfile entry; the syft edge
        # actioncable -> rake must still resolve, which only works if the edge's
        # ref is normalized to the bare purl. Without normalize_ref this edge is
        # silently pruned -- the exact real-world regression this guards.
        doc = sbom.merged_document
        rake = doc['components'].find { |c| c['name'] == 'rake' }
        expect(rake['bom-ref']).to eq('pkg:gem/rake@13.0.0') # deduped to bare purl
        actioncable_ref = doc['components'].find { |c| c['name'] == 'actioncable' }['bom-ref']
        # any actioncable edge dependsOn the bare-purl rake (normalize_ref made the
        # syft ?package-id= edge resolve to the deduped lockfile bom-ref)
        depends = doc['dependencies'].select { |e| e['ref'] == actioncable_ref }.flat_map { |e| e['dependsOn'] }
        expect(depends).to include('pkg:gem/rake@13.0.0')
      end

      it 'prunes syft dependency edges whose refs do not resolve to a kept component ' \
         '(so the graph never dangles and cyclonedx-cli validate passes)' do
        doc = sbom.merged_document
        refs = doc['components'].map { |c| c['bom-ref'] }.compact
        refs << doc['metadata']['component']['bom-ref']
        ref_set = refs.to_set
        dangling = doc['dependencies'].flat_map { |e| [e['ref']] + (e['dependsOn'] || []) }
                                      .reject { |r| ref_set.include?(r) }
        expect(dangling).to be_empty
      end

      def source_of(component)
        (component['properties'] || []).find { |p| p['name'] == 'ood:source' }&.fetch('value', nil)
      end
    end

    describe 'validation' do
      let(:sbom_path) { File.join(tmp, 'ondemand-4.2.1-1.el9.x86_64.cdx.json') }

      before do
        File.write(sbom_path, JSON.pretty_generate(sbom.merged_document))
      end

      it 'produces a document matching the CycloneDX 1.6 required top-level fields' do
        doc = JSON.parse(File.read(sbom_path))
        expect(doc).to include('bomFormat' => 'CycloneDX', 'specVersion' => '1.6')
        expect(doc['components']).to be_an(Array)
        expect(doc['metadata']).to include('component')
      end

      it 'every assembled component carries the required type/name fields' do
        doc = JSON.parse(File.read(sbom_path))
        expect(doc['components']).to all(include('type', 'name'))
      end

      it 'validates schema-clean via the real cyclonedx-cli when it is present on PATH' do
        skip 'cyclonedx-cli not found on PATH' unless system('which cyclonedx-cli > /dev/null 2>&1')

        `cyclonedx-cli validate --input-file #{Shellwords.escape(sbom_path)} --fail-on-errors 2>&1`
        expect($CHILD_STATUS.success?).to be(true)
      end
    end
  end

  # Belt-and-suspenders: runs the REAL full pipeline (real rpm/rpm2archive/cyclonedx-ruby/
  # syft/cyclonedx-cli/gpg binaries, real rpmbuild-produced siblings) end-to-end, including
  # a real GPG sign + real bin/verify-sbom round trip and its adversarial battery. Gated
  # behind an explicit opt-in env var AND tool presence so `bundle exec rspec` stays
  # hermetic and fast by default -- this block must skip cleanly, not fail, when
  # unset/tools missing. This is the committed form of the review harness that first
  # exercised the signing/verification path against real bytes and a real key; run it in
  # the SBOM-enabled buildbox image (which carries all the tools) via SBOM_INTEGRATION=1.
  describe 'full real-tool pipeline', :integration do
    # cyclonedx-npm is NOT required here: the minimal payload carries a Gemfile.lock but no
    # npm evidence, so the gem+syft path exercises generate! without needing an npm scan.
    def required_tools
      ['rpm', 'rpmbuild', 'rpm2archive', 'cyclonedx-ruby', 'syft', 'cyclonedx-cli', 'gpg']
    end

    def key_name
      'OOD SBOM Integration Test Key'
    end

    let(:int_out) { File.join(tmp, 'int-output') }
    let(:gnupghome) { File.join(tmp, 'gnupg') }
    let(:int_build) do
      b = Object.new
      out = int_out
      b.define_singleton_method(:output_dir) { out }
      b.define_singleton_method(:rpms) { Dir.glob(File.join(out, '*.rpm')) }
      b
    end
    let(:int_sbom) { described_class.new(build: int_build) }

    # Generated once in before; a memoized let over a side-effecting key-gen would run at
    # an unpredictable point, so the fingerprint is threaded through a reader instead.
    attr_reader :fingerprint

    before do
      skip 'set SBOM_INTEGRATION=1 to run the full real-tool integration pipeline' unless ENV['SBOM_INTEGRATION']

      missing = required_tools.reject { |tool| system("which #{tool} > /dev/null 2>&1") }
      skip "missing required tools for integration run: #{missing.join(', ')}" unless missing.empty?

      FileUtils.mkdir_p(int_out)
      FileUtils.mkdir_p(gnupghome)
      FileUtils.chmod(0o700, gnupghome)
      @fingerprint = generate_test_key!
      # generate! signs via gpg_passphrase (an empty file) and pins to our fresh key.
      FileUtils.mkdir_p('/ondemand-packaging')
      File.write('/ondemand-packaging/.gpgpass', '')
      ENV['GPG_NAME'] = key_name
      ENV['OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT'] = fingerprint
    end

    after do
      ENV.delete('GPG_NAME')
      ENV.delete('OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT')
      ENV.delete('GNUPGHOME')
    end

    it 'signs a real generated SBOM and verify-sbom passes it, fails a tamper, ' \
       'and fails closed when unpinned' do
      build_rpm!('ondemand', '4.2.0', payload: true)
      build_rpm!('ondemand-ruby', '4.2.0')
      build_rpm!('ondemand-nginx', '1.28.0')

      path = int_sbom.generate!(sign: true)
      expect(File).to exist(path)
      expect(File).to exist("#{path}.asc")
      doc = JSON.parse(File.read(path))
      expect(doc.dig('metadata', 'component', 'name')).to eq('ondemand')
      names = (doc['components'] || []).map { |c| c['name'] }
      expect(names).to include('ondemand-ruby', 'ondemand-nginx', 'rake')

      # Valid signed SBOM, pinned to our key: passes.
      code, = verify_sbom(path, '--fingerprint', fingerprint)
      expect(code).to eq(0)

      # Tamper a shipped rpm: hash mismatch -> fail.
      ruby_rpm = Dir.glob(File.join(int_out, 'ondemand-ruby-*.rpm')).first
      saved = File.binread(ruby_rpm)
      File.binwrite(ruby_rpm, "#{saved}x")
      code, = verify_sbom(path, '--fingerprint', fingerprint)
      expect(code).not_to eq(0)
      File.binwrite(ruby_rpm, saved)

      # Unpinned (no --fingerprint, env pin cleared): fail closed.
      code, out = verify_sbom(path, clear_pin: true)
      expect(code).not_to eq(0)
      expect(out).to match(/no expected GPG fingerprint pinned/)

      # Unpinned WITH the explicit escape hatch: passes with a warning.
      code, out = verify_sbom(path, '--allow-unpinned', clear_pin: true)
      expect(code).to eq(0)
      expect(out).to match(/signer identity is not checked/)
    end

    def generate_test_key!
      ENV['GNUPGHOME'] = gnupghome
      params = File.join(tmp, 'keyparams')
      File.write(params, <<~PARAMS)
        %no-protection
        Key-Type: RSA
        Key-Length: 3072
        Name-Real: #{key_name}
        Expire-Date: 0
        %commit
      PARAMS
      system("gpg --batch --generate-key #{Shellwords.escape(params)} > /dev/null 2>&1") ||
        raise('integration: gpg key generation failed')
      colons = `gpg --with-colons --fingerprint #{Shellwords.escape(key_name)} 2>/dev/null`
      colons.lines.find { |l| l.start_with?('fpr:') }.split(':')[9]
    end

    # Build a real rpm; with payload:true the subject carries a Gemfile.lock so the
    # gem/syft extraction path runs for real.
    # rubocop:disable Style/FormatStringToken -- %{buildroot} is an rpm spec macro, not a Ruby token
    def build_rpm!(name, version, payload: false)
      root = File.join(tmp, "build-#{name}")
      FileUtils.mkdir_p(File.join(root, 'app'))
      if payload
        File.write(File.join(root, 'app', 'Gemfile.lock'), <<~LOCK)
          GEM
            remote: https://rubygems.org/
            specs:
              rake (13.0.6)

          PLATFORMS
            ruby

          DEPENDENCIES
            rake
        LOCK
      else
        File.write(File.join(root, 'app', 'marker'), 'placeholder')
      end
      requires = name == 'ondemand' ? "Requires: ondemand-ruby = #{version}\nRequires: ondemand-nginx = 1.28.0" : ''
      spec = File.join(tmp, "#{name}.spec")
      File.write(spec, <<~SPEC)
        Name: #{name}
        Version: #{version}
        Release: 1.el9
        Summary: integration #{name}
        License: MIT
        BuildArch: x86_64
        #{requires}
        %description
        integration package #{name}
        %install
        mkdir -p %{buildroot}/opt/#{name}
        cp -r #{root}/app/* %{buildroot}/opt/#{name}/
        %files
        /opt/#{name}/*
        %changelog
      SPEC
      topdir = File.join(tmp, 'rpmbuild')
      system("rpmbuild -bb --define '_topdir #{topdir}' #{Shellwords.escape(spec)} > /dev/null 2>&1") ||
        raise("integration: rpmbuild failed for #{name}")
      built = Dir.glob(File.join(topdir, 'RPMS', 'x86_64', "#{name}-#{version}-1.el9.x86_64.rpm")).first
      FileUtils.cp(built, int_out)
    end
    # rubocop:enable Style/FormatStringToken

    # Run bin/verify-sbom as a subprocess. clear_pin unsets the env pin in the child so
    # the "unpinned" cases are genuinely unpinned (the child would otherwise inherit it).
    def verify_sbom(*args, clear_pin: false)
      bin = File.expand_path('../../bin/verify-sbom', __dir__)
      env = clear_pin ? { 'OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT' => nil } : {}
      out = IO.popen(env, ['ruby', bin, *args], err: [:child, :out], &:read)
      [$CHILD_STATUS.exitstatus, out]
    end
  end
end
