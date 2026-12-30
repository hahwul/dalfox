require "file_utils"
require "spec"
require "yaml"
require "./tool"

describe "version_update.cr" do
  root = File.expand_path("../..", __DIR__)
  version_files = %w[
    Cargo.toml Cargo.lock snap/snapcraft.yaml packaging/aur/PKGBUILD
    docs/data/dalfox.json
    docs/content/getting-started/installation.md
    docs/content/getting-started/installation.ko.md
    docs/content/guide/output.md docs/content/guide/output.ko.md
  ]

  it "checks every versioned file on both pull requests and pushes" do
    workflow = YAML::Schema::FailSafe.parse(File.read(File.join(root, ".github/workflows/ci-tooling.yml")))
    docs = YAML::Schema::FailSafe.parse(File.read(File.join(root, ".github/workflows/ci-docs.yml")))
    versioned_docs = version_files.select(&.starts_with?("docs/"))
    %w[pull_request push].each do |event|
      paths = workflow["on"][event]["paths"].as_a.map(&.as_s)
      (version_files - paths).should be_empty

      # Only delegate pages that Tooling checks and lints on the same event.
      docs_paths = docs["on"][event]["paths"].as_a.map(&.as_s)
      docs_paths.take_while { |path| !path.starts_with?("!") }.should contain("docs/**")
      exclusions = docs_paths.select(&.starts_with?("!")).map(&.lchop('!'))
      exclusions.sort.should eq(versioned_docs.sort)
    end
  end

  it "rejects malformed versions before writing and accepts a valid prerelease" do
    fixture = File.tempname("dalfox-version-", nil)
    Dir.mkdir(fixture, 0o700)
    begin
      files = version_files.to_h do |path|
        contents = File.read(File.join(root, path))
        destination = File.join(fixture, path)
        Dir.mkdir_p(File.dirname(destination))
        File.write(destination, contents)
        {destination, contents}
      end

      %w[03.2.4 3.2.4-rc..1 3.2.4-rc. 3.2.4-rc.01 18446744073709551616.0.0].each do |version|
        result = SpecTool.run("version_update", chdir: fixture, input: "#{version}\n")
        result.status.should eq(1)
        result.stdout.should contain("Invalid version: #{version}")
        files.each { |path, contents| File.read(path).should eq(contents) }
      end

      version = "0.0.0-rc.01a.0"
      update = SpecTool.run("version_update", chdir: fixture, input: "#{version}\n")
      update.success?.should be_true
      check = SpecTool.run("version_check", chdir: fixture)
      check.success?.should be_true
      check.stdout.should contain("All versions match: #{version}")
    ensure
      FileUtils.rm_rf(fixture)
    end
  end
end
