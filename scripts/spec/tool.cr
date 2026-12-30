require "../lib/sh"

# CI builds each tool once for the fixtures and the checkout. A local
# `crystal spec` still runs the source without a separate build step.
module SpecTool
  def self.run(name : String, **options)
    if dir = ENV["DALFOX_TOOLING_BIN_DIR"]?
      Sh.run(File.expand_path(name, dir), [] of String, **options)
    else
      script = File.expand_path("../#{name}.cr", __DIR__)
      Sh.run("crystal", ["run", script], **options)
    end
  end
end
