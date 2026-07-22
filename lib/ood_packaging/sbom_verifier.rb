# frozen_string_literal: true

require 'digest'
require 'json'
require 'set'
require 'shellwords'
require 'English'

# Consumer-side verification of a signed SBOM. Fails closed: the detached GPG
# signature is checked FIRST and, if it does not verify, the signer's key does
# not match a pinned fingerprint, or no fingerprint is pinned at all (absent an
# explicit allow_unpinned), the document is never parsed or trusted -- the
# hashes inside an unsigned document are attacker-controlled. Once the signature
# is trusted, coverage is driven from the rpms actually on disk (not just the
# entries the document chose to list), so an unlisted or removed-then-swapped
# artifact cannot pass. Any error on any path returns false, never a crash.
class OodPackaging::SbomVerifier
  # RPMs the SBOM is expected to account for: the ondemand subject and its
  # ondemand-* siblings. A src rpm is not a shipped binary artifact.
  COVERED_RPM_GLOB = 'ondemand*.rpm'

  attr_reader :sbom_path, :rpm_dir, :expected_fingerprint, :allow_unpinned, :results, :errors

  def initialize(sbom_path:, rpm_dir: nil, expected_fingerprint: nil, allow_unpinned: false)
    @sbom_path = sbom_path
    @rpm_dir = rpm_dir || File.dirname(sbom_path)
    @expected_fingerprint =
      expected_fingerprint || ENV.fetch('OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT', nil)
    @allow_unpinned = allow_unpinned
    @results = []
    @errors = []
  end

  # True only when: the detached signature verifies, the signer matches the
  # pinned fingerprint (when one is configured), every rpm on disk is covered by
  # a bound hash, and every bound hash matches. Any failure -> false, and the
  # reason is recorded in #errors / #results for the caller to print.
  def verify!
    @results = []
    @errors = []
    return false unless signature_ok?

    doc = parsed_document
    return false if doc.nil?

    @results = hash_checks(doc)
    coverage_ok? && !@results.empty? && @results.all? { |c| c[:ok] }
  rescue StandardError => e
    # Fail closed: any unexpected error is a verification failure, not a crash.
    @errors << "verification error: #{e.class}: #{e.message}"
    false
  end

  # Verify the detached signature AND, when a fingerprint is pinned, that the
  # signing key matches it. Returns false (recording why) rather than raising.
  def signature_ok?
    signature = "#{sbom_path}.asc"
    unless File.exist?(signature)
      @errors << "missing detached signature: #{signature}"
      return false
    end

    status, exit_ok = gpg_verify_status(signature)
    return false if status.nil?

    fingerprints = validsig_fingerprints(status)
    if fingerprints.empty?
      @errors << 'signature did not verify (no VALIDSIG)'
      return false
    end

    # A VALIDSIG alone is not enough: with multiple signatures on one file, gpg
    # can emit a VALIDSIG for a good one AND exit non-zero for a bad one. Require
    # both -- every signature present must verify.
    unless exit_ok
      @errors << 'gpg exited non-zero despite a VALIDSIG (another signature on the file failed to verify)'
      return false
    end

    signer_fingerprint_ok?(fingerprints)
  end

  private

  # Run gpg with a machine-readable status stream. Returns [status_text,
  # exit_ok], or [nil, false] (recording the error) if gpg cannot be run at
  # all -- fail closed, never let an Errno bubble up as a crash.
  def gpg_verify_status(signature)
    status = `gpg --status-fd 1 --verify #{Shellwords.escape(signature)} #{Shellwords.escape(sbom_path)} 2>/dev/null`
    [status, $CHILD_STATUS.success?]
  rescue SystemCallError => e
    @errors << "could not run gpg: #{e.message}"
    [nil, false]
  end

  # gpg's VALIDSIG status line is:
  #   VALIDSIG <signing-key-fpr> <date> ... <primary-key-fpr>
  # The first field is the key that actually signed (a SIGNING SUBKEY on a
  # conventionally-structured release key); the last field is the PRIMARY key
  # fingerprint. Return both so a consumer can pin either -- an operator naturally
  # pins the primary fingerprint (what `gpg --fingerprint` shows first), but the
  # signing subkey is what appears in field 1, and requiring only one would
  # reject every legitimately-signed SBOM whenever a subkey signs.
  def validsig_fingerprints(status)
    line = status.lines.find { |l| l.start_with?('[GNUPG:] VALIDSIG ') }
    return [] unless line

    fields = line.split[2..] || []
    [fields.first, fields.last].compact.grep(/\A[0-9A-F]+\z/).uniq
  end

  # When a fingerprint is pinned, one of the signature's fingerprints (signing
  # subkey or primary) must match it. Unpinned verification FAILS CLOSED unless
  # allow_unpinned was explicitly requested -- otherwise "the signature is valid"
  # only means "some key in the consumer's keyring signed this", which any
  # attacker whose key the consumer has ever imported can satisfy. Symmetric with
  # the producer-side assert_signing_key! (sbom.rb), which refuses to sign
  # unpinned without an explicit escape hatch.
  def signer_fingerprint_ok?(fingerprints)
    if expected_fingerprint.nil? || expected_fingerprint.empty?
      unless allow_unpinned
        @errors << 'no expected GPG fingerprint pinned: the signature is cryptographically valid but ' \
                   'the signer could be ANY key in the local keyring. Set ' \
                   'OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT (or --fingerprint), or pass ' \
                   '--allow-unpinned to accept an unverified signer.'
        return false
      end
      warn 'WARNING: unpinned verification explicitly allowed; signature is valid but ' \
           'signer identity is not checked against a known OOD key.'
      return true
    end

    pinned = expected_fingerprint.delete(' ')
    return true if fingerprints.any? { |f| f.casecmp?(pinned) }

    @errors << "signer fingerprints #{fingerprints.join(', ')} do not match pinned #{expected_fingerprint}"
    false
  end

  def parsed_document
    JSON.parse(File.read(sbom_path))
  rescue JSON::ParserError => e
    @errors << "malformed SBOM JSON: #{e.message}"
    nil
  end

  # Fail if any covered rpm on disk is not accounted for by a bound, checked
  # hash. This inverts the trust direction: coverage is the set actually shipped,
  # not the set the (now-trusted) document chose to enumerate.
  def coverage_ok?
    on_disk = Dir.glob(File.join(rpm_dir, COVERED_RPM_GLOB))
                 .grep_v(/\.src\.rpm\z/)
                 .map { |f| File.expand_path(f) }
    checked = @results.map { |c| c[:rpm] && File.expand_path(c[:rpm]) }.compact.to_set
    uncovered = on_disk.reject { |f| checked.include?(f) }
    return true if uncovered.empty?

    uncovered.each { |f| @errors << "on-disk rpm not covered by the SBOM: #{File.basename(f)}" }
    false
  end

  # [{ name:, expected:, actual:, ok:, rpm: }] for the subject rpm and every
  # sibling component that carries a SHA-256 hash.
  def hash_checks(doc)
    (subject_hash_targets(doc) + sibling_hash_targets(doc)).map do |target|
      actual = artifact_sha256(target[:rpm])
      target.merge(actual: actual, ok: !actual.nil? && actual == target[:expected])
    end
  end

  def subject_hash_targets(doc)
    subject = doc.dig('metadata', 'component') || {}
    sha = sha256_from(subject['hashes']) || property_sha256(doc)
    return [] unless sha

    [{ name: subject['name'], expected: sha, rpm: rpm_for(subject['name']) }]
  end

  # Only the sibling RPM components are on-disk artifacts to hash-verify. The
  # merged document ALSO carries the app's gem/npm dependencies as components
  # (each with its own SHA-256), and those are library purls (pkg:gem, pkg:npm),
  # not shipped RPMs -- trying to resolve them to an rpm on disk finds nothing
  # and would fail every verification. Gate on the CycloneDX purl: an RPM
  # component is pkg:rpm/*.
  def sibling_hash_targets(doc)
    (doc['components'] || []).filter_map do |component|
      next unless rpm_component?(component)

      sha = sha256_from(component['hashes'])
      next unless sha

      { name: component['name'], expected: sha, rpm: rpm_for(component['name']) }
    end
  end

  # An RPM artifact carries a pkg:rpm purl. Fall back to the ondemand-* naming
  # convention when a producer emitted no purl, so a hash-bearing sibling is
  # never silently skipped.
  def rpm_component?(component)
    purl = component['purl'].to_s
    return true if purl.start_with?('pkg:rpm/')
    return false unless purl.empty?

    component['name'].to_s.start_with?('ondemand-')
  end

  # The bespoke ood:artifact:sha256 property is the subject hash for consumers on
  # tooling that reads properties rather than metadata.component.hashes.
  def property_sha256(doc)
    prop = (doc.dig('metadata', 'properties') || []).find { |p| p['name'] == 'ood:artifact:sha256' }
    prop && prop['value']
  end

  def sha256_from(hashes)
    entry = (hashes || []).find { |h| h['alg'] == 'SHA-256' }
    entry && entry['content']
  end

  # Resolve the rpm filename for a component name by globbing rpm_dir. Raise-free:
  # returns nil on no match; on multiple versions the ambiguity surfaces as an
  # uncovered/mismatched artifact rather than a silent pick.
  def rpm_for(name)
    return nil unless name

    matches = Dir.glob(File.join(rpm_dir, "#{name}-*.rpm"))
                 .grep_v(/\.src\.rpm\z/)
                 .select { |f| File.basename(f) =~ /\A#{Regexp.escape(name)}-\d/ }
    matches.one? ? matches.first : nil
  end

  def artifact_sha256(rpm)
    return nil unless rpm && File.exist?(rpm)

    Digest::SHA256.file(rpm).hexdigest
  end
end
