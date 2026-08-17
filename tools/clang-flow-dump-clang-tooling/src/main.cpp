#include "clang/AST/Attr.h"
#include "clang/AST/DeclCXX.h"
#include "clang/AST/StmtVisitor.h"
#include "clang/Analysis/CFG.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/FrontendActions.h"
#if __has_include("clang/Index/USRGeneration.h")
#include "clang/Index/USRGeneration.h"
#else
#include "clang/UnifiedSymbolResolution/USRGeneration.h"
#endif
#include "clang/Lex/Lexer.h"
#include "clang/Tooling/JSONCompilationDatabase.h"
#include "clang/Tooling/Tooling.h"
#include "llvm/ADT/SmallString.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Path.h"
#if __has_include("llvm/Support/VCSRevision.h")
#include "llvm/Support/VCSRevision.h"
#endif
#include "llvm/Support/raw_ostream.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <fstream>
#include <iostream>
#include <memory>
#include <numeric>
#include <optional>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

using namespace clang;
using namespace clang::tooling;

namespace {

constexpr const char *kCollector = "clang_tooling_true_cfg_v1";

struct SolvedWriteEffect {
  std::string location;
  std::unordered_set<std::string> dependencies;
};

struct SolvedSummary {
  std::string summary_id;
  std::unordered_set<std::string> return_dependencies;
  std::vector<std::string> return_points_to;
  bool return_points_to_unknown = false;
  std::vector<SolvedWriteEffect> write_effects;
  bool unknown = false;
};

struct SolvedCallResolution {
  std::string dispatch_kind = "unknown";
  std::vector<std::string> candidate_callee_usrs;
  bool target_set_complete = false;
  std::vector<std::string> resolution_reasons;
  std::unordered_set<std::string> return_dependencies;
  std::vector<std::string> return_points_to;
  bool return_points_to_unknown = false;
  std::vector<std::string> summary_ids;
};

struct Cli {
  std::string project_root;
  std::string compdb;
  std::string out;
  std::string tu_identity_map;
  std::string summary_db;
  std::string fact_owner_map;
  std::string call_resolution_db;
  std::string analysis_world = "open_world";
  bool summary_only = false;
};

struct Position {
  unsigned line = 0;
  unsigned column = 0;
  unsigned offset = 0;
};

struct RangeInfo {
  std::string path;
  std::optional<std::string> relative_path;
  Position start;
  Position end;
};

struct Counts {
  size_t translation_units = 0;
  size_t parsed_translation_units = 0;
  size_t failed_translation_units = 0;
  size_t functions = 0;
  size_t cfg_blocks = 0;
  size_t cfg_edges = 0;
  size_t cfg_elements = 0;
  size_t symbol_occurrences = 0;
  size_t var_accesses = 0;
  size_t call_facts = 0;
  size_t flow_edges = 0;
  size_t def_use_edges = 0;
  size_t abstract_locations = 0;
  size_t function_summary_constraints = 0;
  size_t call_resolutions = 0;
  size_t method_hierarchy = 0;
  size_t diagnostics = 0;
};

struct Outputs {
  std::ofstream functions;
  std::ofstream cfg_blocks;
  std::ofstream cfg_edges;
  std::ofstream cfg_elements;
  std::ofstream symbol_occurrences;
  std::ofstream var_accesses;
  std::ofstream call_facts;
  std::ofstream flow_edges;
  std::ofstream abstract_locations;
  std::ofstream function_summary_constraints;
  std::ofstream call_resolutions;
  std::ofstream method_hierarchy;
  std::ofstream diagnostics;
  std::unordered_set<std::string> seen_functions;
  std::unordered_set<std::string> seen_blocks;
  std::unordered_set<std::string> seen_cfg_edges;
  std::unordered_set<std::string> seen_elements;
  std::unordered_set<std::string> seen_occurrences;
  std::unordered_set<std::string> seen_var_accesses;
  std::unordered_set<std::string> seen_call_facts;
  std::unordered_set<std::string> seen_flow_edges;
  std::unordered_set<std::string> seen_abstract_locations;
  std::unordered_set<std::string> seen_function_summary_constraints;
  std::unordered_set<std::string> seen_method_hierarchy;
  Counts counts;
};

struct Context {
  std::string project_root;
  std::string compdb;
  std::string compdb_dir;
  std::string out;
  std::unordered_map<std::string, size_t> tu_ids_by_path;
  std::unordered_map<std::string, SolvedSummary> summaries_by_usr;
  std::unordered_map<std::string, SolvedCallResolution> call_resolutions_by_id;
  std::unordered_map<std::string, size_t> fact_owner_by_path;
  std::string analysis_world = "open_world";
  bool summary_only = false;
  Outputs *outputs = nullptr;
};

struct ElementContext {
  size_t tu_id = 0;
  std::string function_id;
  std::string block_id;
  std::string element_id;
};

std::string usage() {
  return "usage: clang-flow-dump-clang-tooling --project-root PATH --compdb PATH --out PATH [--tu-identity-map PATH] [--summary-db PATH] [--fact-owner-map PATH] [--call-resolution-db PATH] [--summary-only]";
}

std::optional<Cli> parse_cli(int argc, const char **argv) {
  Cli cli;
  for (int i = 1; i < argc; ++i) {
    std::string arg = argv[i];
    auto read_value = [&](std::string *target) -> bool {
      if (i + 1 >= argc) {
        return false;
      }
      *target = argv[++i];
      return true;
    };
    if (arg == "--project-root" || arg == "--root") {
      if (!read_value(&cli.project_root)) return std::nullopt;
    } else if (arg == "--compdb" || arg == "--compile-db") {
      if (!read_value(&cli.compdb)) return std::nullopt;
    } else if (arg == "--out") {
      if (!read_value(&cli.out)) return std::nullopt;
    } else if (arg == "--tu-identity-map") {
      if (!read_value(&cli.tu_identity_map)) return std::nullopt;
    } else if (arg == "--summary-db") {
      if (!read_value(&cli.summary_db)) return std::nullopt;
    } else if (arg == "--fact-owner-map") {
      if (!read_value(&cli.fact_owner_map)) return std::nullopt;
    } else if (arg == "--call-resolution-db") {
      if (!read_value(&cli.call_resolution_db)) return std::nullopt;
    } else if (arg == "--analysis-world") {
      if (!read_value(&cli.analysis_world)) return std::nullopt;
      if (cli.analysis_world != "open_world" && cli.analysis_world != "closed_program") {
        return std::nullopt;
      }
    } else if (arg == "--summary-only") {
      cli.summary_only = true;
    } else if (arg.rfind("--project-root=", 0) == 0) {
      cli.project_root = arg.substr(std::string("--project-root=").size());
    } else if (arg.rfind("--root=", 0) == 0) {
      cli.project_root = arg.substr(std::string("--root=").size());
    } else if (arg.rfind("--compdb=", 0) == 0) {
      cli.compdb = arg.substr(std::string("--compdb=").size());
    } else if (arg.rfind("--compile-db=", 0) == 0) {
      cli.compdb = arg.substr(std::string("--compile-db=").size());
    } else if (arg.rfind("--out=", 0) == 0) {
      cli.out = arg.substr(std::string("--out=").size());
    } else if (arg.rfind("--tu-identity-map=", 0) == 0) {
      cli.tu_identity_map = arg.substr(std::string("--tu-identity-map=").size());
    } else if (arg.rfind("--summary-db=", 0) == 0) {
      cli.summary_db = arg.substr(std::string("--summary-db=").size());
    } else if (arg.rfind("--fact-owner-map=", 0) == 0) {
      cli.fact_owner_map = arg.substr(std::string("--fact-owner-map=").size());
    } else if (arg.rfind("--call-resolution-db=", 0) == 0) {
      cli.call_resolution_db = arg.substr(std::string("--call-resolution-db=").size());
    } else if (arg.rfind("--analysis-world=", 0) == 0) {
      cli.analysis_world = arg.substr(std::string("--analysis-world=").size());
      if (cli.analysis_world != "open_world" && cli.analysis_world != "closed_program") {
        return std::nullopt;
      }
    } else {
      return std::nullopt;
    }
  }
  if (cli.project_root.empty() || cli.compdb.empty() || cli.out.empty()) {
    return std::nullopt;
  }
  return cli;
}

std::string normalize_slashes(std::string value) {
  std::replace(value.begin(), value.end(), '\\', '/');
  while (value.size() > 1 && value.back() == '/') {
    value.pop_back();
  }
  return value;
}

std::string absolute_path(std::string value) {
  llvm::SmallString<256> path(value);
  std::error_code ec = llvm::sys::fs::make_absolute(path);
  if (ec) {
    return normalize_slashes(value);
  }
  llvm::sys::path::remove_dots(path, true);
  return normalize_slashes(path.str().str());
}

std::string compile_command_source_path(const CompileCommand &command) {
  llvm::SmallString<256> path(command.Filename);
  if (!llvm::sys::path::is_absolute(path)) {
    llvm::SmallString<256> directory(command.Directory);
    llvm::sys::path::append(directory, path);
    path = directory;
  }
  llvm::sys::path::remove_dots(path, true);
  return normalize_slashes(path.str().str());
}

std::string parent_path(const std::string &value) {
  llvm::StringRef ref(value);
  return normalize_slashes(llvm::sys::path::parent_path(ref).str());
}

bool load_tu_identity_map(const std::string &path,
                          std::unordered_map<std::string, size_t> &identities,
                          std::string &error) {
  auto buffer = llvm::MemoryBuffer::getFile(path);
  if (!buffer) {
    error = buffer.getError().message();
    return false;
  }
  auto parsed = llvm::json::parse(buffer.get()->getBuffer());
  if (!parsed) {
    error = llvm::toString(parsed.takeError());
    return false;
  }
  auto *entries = parsed->getAsArray();
  if (!entries) {
    error = "TU identity map must be a JSON array";
    return false;
  }
  for (const auto &entry : *entries) {
    auto *object = entry.getAsObject();
    if (!object) {
      error = "TU identity map entries must be objects";
      return false;
    }
    auto source_path = object->getString("path");
    auto tu_id = object->getInteger("tu_id");
    if (!source_path || !tu_id || *tu_id < 0) {
      error = "TU identity map entries require path and non-negative tu_id";
      return false;
    }
    std::string normalized = absolute_path(source_path->str());
    auto [found, inserted] = identities.emplace(normalized, static_cast<size_t>(*tu_id));
    if (!inserted && found->second != static_cast<size_t>(*tu_id)) {
      error = "conflicting TU identities for " + normalized;
      return false;
    }
  }
  return true;
}

bool load_summary_db(const std::string &path,
                     std::unordered_map<std::string, SolvedSummary> &summaries,
                     std::string &error) {
  std::ifstream input(path);
  if (!input) {
    error = "unable to open summary database";
    return false;
  }
  std::string line;
  size_t line_number = 0;
  while (std::getline(input, line)) {
    ++line_number;
    if (line.empty()) continue;
    auto parsed = llvm::json::parse(line);
    if (!parsed) {
      error = "invalid summary JSON at line " + std::to_string(line_number) + ": " +
              llvm::toString(parsed.takeError());
      return false;
    }
    auto *object = parsed->getAsObject();
    if (!object) {
      error = "summary database entries must be objects";
      return false;
    }
    auto function_usr = object->getString("function_usr");
    auto summary_id = object->getString("summary_id");
    if (!function_usr || function_usr->empty() || !summary_id) continue;
    SolvedSummary summary;
    summary.summary_id = summary_id->str();
    summary.unknown = object->getBoolean("unknown").value_or(true);
    if (auto *dependencies = object->getArray("return_dependencies")) {
      for (const auto &dependency : *dependencies) {
        if (auto value = dependency.getAsString()) summary.return_dependencies.insert(value->str());
      }
    }
    summary.return_points_to_unknown =
        object->getBoolean("return_points_to_unknown").value_or(true);
    if (auto *targets = object->getArray("return_points_to")) {
      for (const auto &target : *targets) {
        if (auto value = target.getAsString()) summary.return_points_to.push_back(value->str());
      }
    }
    if (auto *effects = object->getArray("write_effects")) {
      for (const auto &effect_value : *effects) {
        auto *effect_object = effect_value.getAsObject();
        if (!effect_object) continue;
        auto location = effect_object->getString("location");
        if (!location) continue;
        SolvedWriteEffect effect;
        effect.location = location->str();
        if (auto *dependencies = effect_object->getArray("dependencies")) {
          for (const auto &dependency : *dependencies) {
            if (auto value = dependency.getAsString()) effect.dependencies.insert(value->str());
          }
        }
        summary.write_effects.push_back(std::move(effect));
      }
    }
    summaries[function_usr->str()] = std::move(summary);
  }
  return true;
}

bool load_call_resolution_db(
    const std::string &path,
    std::unordered_map<std::string, SolvedCallResolution> &resolutions,
    std::string &error) {
  std::ifstream input(path);
  if (!input) {
    error = "unable to open call resolution database";
    return false;
  }
  std::string line;
  size_t line_number = 0;
  while (std::getline(input, line)) {
    ++line_number;
    if (line.empty()) continue;
    auto parsed = llvm::json::parse(line);
    if (!parsed) {
      error = "invalid call resolution JSON at line " + std::to_string(line_number) + ": " +
              llvm::toString(parsed.takeError());
      return false;
    }
    auto *object = parsed->getAsObject();
    if (!object) {
      error = "call resolution entries must be objects";
      return false;
    }
    auto call_id = object->getString("call_id");
    if (!call_id || call_id->empty()) {
      error = "call resolution entries require call_id";
      return false;
    }
    SolvedCallResolution resolution;
    resolution.dispatch_kind = object->getString("dispatch_kind").value_or("unknown").str();
    resolution.target_set_complete = object->getBoolean("target_set_complete").value_or(false);
    resolution.return_points_to_unknown =
        object->getBoolean("return_points_to_unknown").value_or(true);
    auto read_strings = [&](llvm::StringRef key, std::vector<std::string> &target) {
      if (auto *values = object->getArray(key)) {
        for (const auto &value : *values) {
          if (auto text = value.getAsString()) target.push_back(text->str());
        }
      }
    };
    read_strings("candidate_callee_usrs", resolution.candidate_callee_usrs);
    read_strings("resolution_reasons", resolution.resolution_reasons);
    read_strings("return_points_to", resolution.return_points_to);
    read_strings("summary_ids", resolution.summary_ids);
    if (auto *dependencies = object->getArray("return_dependencies")) {
      for (const auto &dependency : *dependencies) {
        if (auto text = dependency.getAsString()) resolution.return_dependencies.insert(text->str());
      }
    }
    resolutions[call_id->str()] = std::move(resolution);
  }
  return true;
}

bool starts_with_path(const std::string &path, const std::string &prefix) {
  if (prefix.empty()) return false;
  if (path == prefix) return true;
  return path.size() > prefix.size() && path.compare(0, prefix.size(), prefix) == 0 &&
         path[prefix.size()] == '/';
}

std::optional<std::string> relative_path(const std::string &root, const std::string &path) {
  if (!starts_with_path(path, root)) return std::nullopt;
  std::string rel = path.substr(root.size());
  if (!rel.empty() && rel.front() == '/') rel.erase(rel.begin());
  return rel;
}

std::string json_escape(const std::string &value) {
  std::string out;
  out.reserve(value.size() + 8);
  for (char c : value) {
    switch (c) {
      case '\\': out += "\\\\"; break;
      case '"': out += "\\\""; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (static_cast<unsigned char>(c) < 0x20) {
          out += "\\u00";
          const char *hex = "0123456789abcdef";
          out += hex[(c >> 4) & 0xf];
          out += hex[c & 0xf];
        } else {
          out += c;
        }
    }
  }
  return out;
}

std::string json_string(const std::string &value) {
  return "\"" + json_escape(value) + "\"";
}

std::string json_opt(const std::optional<std::string> &value) {
  return value ? json_string(*value) : "null";
}

std::string json_range(const RangeInfo &range) {
  std::ostringstream out;
  out << "{\"start\":{\"line\":" << range.start.line << ",\"column\":" << range.start.column
      << ",\"offset\":" << range.start.offset << "},\"end\":{\"line\":" << range.end.line
      << ",\"column\":" << range.end.column << ",\"offset\":" << range.end.offset << "}}";
  return out.str();
}

uint64_t fnv1a(const std::vector<std::string> &parts) {
  uint64_t hash = 1469598103934665603ull;
  for (const auto &part : parts) {
    for (unsigned char c : part) {
      hash ^= c;
      hash *= 1099511628211ull;
    }
    hash ^= 0;
    hash *= 1099511628211ull;
  }
  return hash;
}

std::string stable_id(const std::string &prefix, const std::vector<std::string> &parts) {
  std::ostringstream out;
  out << prefix << ":";
  out << std::hex << fnv1a(parts);
  return out.str();
}

std::string range_key(const RangeInfo &range) {
  std::ostringstream out;
  out << range.path << ":" << range.start.line << ":" << range.start.column << ":"
      << range.start.offset << "-" << range.end.line << ":" << range.end.column << ":"
      << range.end.offset;
  return out.str();
}

std::string usr_for_decl(const Decl *decl) {
  if (!decl) return "";
  llvm::SmallString<128> usr;
  if (clang::index::generateUSRForDecl(decl, usr)) {
    return "";
  }
  return usr.str().str();
}

std::string name_for_decl(const Decl *decl) {
  if (const auto *named = llvm::dyn_cast_or_null<NamedDecl>(decl)) {
    return named->getQualifiedNameAsString();
  }
  return "";
}

std::string display_name_for_function(const FunctionDecl *decl) {
  if (!decl) return "";
  std::string out;
  llvm::raw_string_ostream stream(out);
  decl->printName(stream);
  return stream.str();
}

std::optional<RangeInfo> range_for_source_range(
    const SourceRange &source_range,
    const SourceManager &sm,
    const LangOptions &lang,
    const Context &context) {
  if (source_range.isInvalid()) return std::nullopt;
  SourceLocation begin = sm.getSpellingLoc(source_range.getBegin());
  SourceLocation end = sm.getSpellingLoc(source_range.getEnd());
  if (begin.isInvalid() || end.isInvalid()) return std::nullopt;
  SourceLocation token_end = Lexer::getLocForEndOfToken(end, 0, sm, lang);
  if (token_end.isValid()) {
    end = token_end;
  }
  if (!begin.isFileID() || !end.isFileID()) return std::nullopt;
  std::string path = normalize_slashes(sm.getFilename(begin).str());
  if (path.empty()) return std::nullopt;
  path = absolute_path(path);
  if (!starts_with_path(path, context.project_root) && !starts_with_path(path, context.compdb_dir)) {
    return std::nullopt;
  }
  RangeInfo range;
  range.path = path;
  range.relative_path = relative_path(context.project_root, path);
  range.start.line = sm.getSpellingLineNumber(begin);
  range.start.column = sm.getSpellingColumnNumber(begin);
  range.start.offset = sm.getFileOffset(begin);
  range.end.line = sm.getSpellingLineNumber(end);
  range.end.column = sm.getSpellingColumnNumber(end);
  range.end.offset = sm.getFileOffset(end);
  return range;
}

std::optional<RangeInfo> range_for_stmt(
    const Stmt *stmt,
    const SourceManager &sm,
    const LangOptions &lang,
    const Context &context) {
  if (!stmt) return std::nullopt;
  return range_for_source_range(stmt->getSourceRange(), sm, lang, context);
}

std::optional<RangeInfo> range_for_decl(
    const Decl *decl,
    const SourceManager &sm,
    const LangOptions &lang,
    const Context &context) {
  if (!decl) return std::nullopt;
  return range_for_source_range(decl->getSourceRange(), sm, lang, context);
}

struct RefInfo {
  const Expr *expr = nullptr;
  const ValueDecl *decl = nullptr;
  bool is_member = false;
};

bool is_flow_value_decl(const ValueDecl *decl) {
  return llvm::isa_and_nonnull<VarDecl>(decl) || llvm::isa_and_nonnull<FieldDecl>(decl);
}

const Expr *ignore_expr(const Expr *expr) {
  return expr ? expr->IgnoreParenImpCasts() : nullptr;
}

std::string decl_key(const ValueDecl *decl) {
  std::string usr = usr_for_decl(decl);
  if (!usr.empty()) return usr;
  return name_for_decl(decl);
}

std::optional<std::string> access_path_for_expr(const Expr *expr) {
  expr = ignore_expr(expr);
  if (!expr) return std::nullopt;
  if (const auto *member = llvm::dyn_cast<MemberExpr>(expr)) {
    std::string member_name = member->getMemberDecl() ? member->getMemberDecl()->getNameAsString() : "";
    auto base = access_path_for_expr(member->getBase());
    if (base && !base->empty() && !member_name.empty()) return *base + "." + member_name;
    if (!member_name.empty()) return member_name;
    return base;
  }
  if (const auto *decl_ref = llvm::dyn_cast<DeclRefExpr>(expr)) {
    return name_for_decl(decl_ref->getDecl());
  }
  if (const auto *unary = llvm::dyn_cast<UnaryOperator>(expr)) {
    auto inner = access_path_for_expr(unary->getSubExpr());
    if (!inner) return std::nullopt;
    if (unary->getOpcode() == UO_Deref) return "*" + *inner;
    if (unary->getOpcode() == UO_AddrOf) return "&" + *inner;
  }
  if (const auto *subscript = llvm::dyn_cast<ArraySubscriptExpr>(expr)) {
    auto base = access_path_for_expr(subscript->getBase());
    if (base && !base->empty()) return *base + "[]";
  }
  if (llvm::isa<CXXThisExpr>(expr)) {
    return std::string("this");
  }
  return std::nullopt;
}

void collect_refs_inner(const Stmt *stmt, std::vector<RefInfo> &refs) {
  if (!stmt) return;
  if (const auto *expr = llvm::dyn_cast<DeclRefExpr>(stmt)) {
    if (is_flow_value_decl(expr->getDecl())) {
      refs.push_back({expr, expr->getDecl(), false});
    }
  } else if (const auto *expr = llvm::dyn_cast<MemberExpr>(stmt)) {
    if (is_flow_value_decl(expr->getMemberDecl())) {
      refs.push_back({expr, expr->getMemberDecl(), true});
      return;
    }
  }
  for (const Stmt *child : stmt->children()) {
    collect_refs_inner(child, refs);
  }
}

std::vector<RefInfo> collect_refs(const Stmt *stmt) {
  if (!stmt) return {};
  std::vector<RefInfo> refs;
  collect_refs_inner(stmt, refs);
  std::sort(refs.begin(), refs.end(), [](const auto &a, const auto &b) {
    return a.expr->getBeginLoc().getRawEncoding() < b.expr->getBeginLoc().getRawEncoding();
  });
  return refs;
}

enum class AliasKind {
  Pointer,
  Reference,
};

std::optional<std::string> constant_index_component(const Expr *expr);
std::optional<std::string> structural_location_for_expr(const Expr *expr);

struct AliasTarget {
  const ValueDecl *decl = nullptr;
  const Expr *expr = nullptr;
  std::string location_key;
};

struct AliasBinding {
  AliasKind kind = AliasKind::Pointer;
  std::vector<AliasTarget> targets;
  bool may_be_unknown = false;
};

bool same_alias_target(const AliasTarget &left, const AliasTarget &right) {
  if (!left.location_key.empty() || !right.location_key.empty()) {
    return left.location_key == right.location_key;
  }
  return left.decl == right.decl;
}

void add_alias_target(AliasBinding &binding, const AliasTarget &target) {
  if (!target.decl && target.location_key.empty()) return;
  auto found = std::find_if(binding.targets.begin(), binding.targets.end(), [&](const AliasTarget &existing) {
    return same_alias_target(existing, target);
  });
  if (found == binding.targets.end()) {
    binding.targets.push_back(target);
  }
}

struct AliasState {
  std::unordered_map<std::string, AliasBinding> bindings;

  void assign(const ValueDecl *alias,
              AliasKind kind,
              const std::vector<AliasTarget> &targets,
              bool may_be_unknown) {
    if (!alias) return;
    std::string key = decl_key(alias);
    if (key.empty()) return;
    AliasBinding binding;
    binding.kind = kind;
    binding.may_be_unknown = may_be_unknown;
    for (const auto &target : targets) add_alias_target(binding, target);
    bindings[key] = std::move(binding);
  }

  const AliasBinding *lookup(const ValueDecl *alias) const {
    if (!alias) return nullptr;
    std::string key = decl_key(alias);
    if (key.empty()) return nullptr;
    auto found = bindings.find(key);
    if (found == bindings.end()) return nullptr;
    return &found->second;
  }

  bool same_as(const AliasState &other) const {
    if (bindings.size() != other.bindings.size()) return false;
    for (const auto &[key, binding] : bindings) {
      auto found = other.bindings.find(key);
      if (found == other.bindings.end()) return false;
      const AliasBinding &other_binding = found->second;
      if (binding.kind != other_binding.kind ||
          binding.may_be_unknown != other_binding.may_be_unknown ||
          binding.targets.size() != other_binding.targets.size()) {
        return false;
      }
      for (const auto &target : binding.targets) {
        if (std::none_of(other_binding.targets.begin(), other_binding.targets.end(), [&](const AliasTarget &candidate) {
              return same_alias_target(target, candidate);
            })) {
          return false;
        }
      }
    }
    return true;
  }

  static AliasState join(const std::vector<const AliasState *> &predecessors) {
    AliasState joined;
    if (predecessors.empty()) return joined;

    std::unordered_set<std::string> keys;
    for (const AliasState *state : predecessors) {
      for (const auto &[key, _] : state->bindings) keys.insert(key);
    }

    for (const auto &key : keys) {
      std::optional<AliasKind> kind;
      AliasBinding merged;
      for (const AliasState *state : predecessors) {
        auto found = state->bindings.find(key);
        if (found == state->bindings.end()) {
          merged.may_be_unknown = true;
          continue;
        }
        const AliasBinding &incoming = found->second;
        if (!kind) {
          kind = incoming.kind;
          merged.kind = incoming.kind;
        } else if (*kind != incoming.kind) {
          merged.may_be_unknown = true;
        }
        merged.may_be_unknown = merged.may_be_unknown || incoming.may_be_unknown;
        for (const auto &target : incoming.targets) add_alias_target(merged, target);
      }
      joined.bindings.emplace(key, std::move(merged));
    }
    return joined;
  }
};

std::optional<RefInfo> single_ref(const Expr *expr) {
  auto refs = collect_refs(expr);
  if (refs.size() != 1) return std::nullopt;
  return refs.front();
}

std::optional<RefInfo> address_of_ref(const Expr *expr) {
  expr = ignore_expr(expr);
  const auto *unary = llvm::dyn_cast_or_null<UnaryOperator>(expr);
  if (!unary || unary->getOpcode() != UO_AddrOf) return std::nullopt;
  const Expr *target = ignore_expr(unary->getSubExpr());
  auto refs = collect_refs(target);
  if (refs.empty()) return std::nullopt;
  return RefInfo{target, refs.front().decl, llvm::isa<MemberExpr>(target)};
}

const FunctionDecl *function_value_ref(const Expr *expr) {
  expr = ignore_expr(expr);
  if (const auto *unary = llvm::dyn_cast_or_null<UnaryOperator>(expr)) {
    if (unary->getOpcode() == UO_AddrOf) return function_value_ref(unary->getSubExpr());
  }
  const auto *ref = llvm::dyn_cast_or_null<DeclRefExpr>(expr);
  return ref ? llvm::dyn_cast<FunctionDecl>(ref->getDecl()) : nullptr;
}

const VarDecl *direct_var_ref(const Expr *expr) {
  expr = ignore_expr(expr);
  const auto *ref = llvm::dyn_cast_or_null<DeclRefExpr>(expr);
  return ref ? llvm::dyn_cast<VarDecl>(ref->getDecl()) : nullptr;
}

struct AliasValue {
  std::vector<AliasTarget> targets;
  bool may_be_unknown = false;
};

AliasTarget alias_target_for_ref(const RefInfo &ref) {
  return AliasTarget{ref.decl, ref.expr, structural_location_for_expr(ref.expr).value_or("")};
}

std::optional<std::string> heap_location_for_expr(const Expr *expr, ASTContext &ast) {
  expr = ignore_expr(expr);
  bool allocation = llvm::isa_and_nonnull<CXXNewExpr>(expr);
  if (const auto *call = llvm::dyn_cast_or_null<CallExpr>(expr)) {
    const FunctionDecl *callee = call->getDirectCallee();
    std::string name = callee ? callee->getNameAsString() : "";
    allocation = name == "malloc" || name == "calloc";
  }
  if (!allocation) return std::nullopt;
  SourceManager &sm = ast.getSourceManager();
  SourceLocation location = sm.getSpellingLoc(expr->getBeginLoc());
  if (location.isInvalid() || !location.isFileID()) return std::nullopt;
  std::string path = normalize_slashes(sm.getFilename(location).str());
  if (path.empty()) return std::nullopt;
  return "heap:" + stable_id("allocation", {absolute_path(path), std::to_string(sm.getFileOffset(location))});
}

AliasValue resolve_pointer_value(const Expr *expr, const AliasState &state, ASTContext &ast) {
  AliasValue value;
  if (!expr) {
    value.may_be_unknown = true;
    return value;
  }
  expr = expr->IgnoreParenCasts();
  if (expr->isNullPointerConstant(ast, Expr::NPC_ValueDependentIsNotNull)) {
    return value;
  }
  if (const FunctionDecl *function = function_value_ref(expr)) {
    std::string usr = usr_for_decl(function->getCanonicalDecl());
    if (usr.empty()) {
      value.may_be_unknown = true;
    } else {
      value.targets.push_back(AliasTarget{function->getCanonicalDecl(), expr, "function:" + usr});
    }
    return value;
  }
  if (auto heap = heap_location_for_expr(expr, ast)) {
    value.targets.push_back(AliasTarget{nullptr, expr, *heap});
    return value;
  }
  if (auto ref = address_of_ref(expr)) {
    value.targets.push_back(alias_target_for_ref(*ref));
    return value;
  }
  if (const VarDecl *source = direct_var_ref(expr)) {
    if (source->getType()->isArrayType()) {
      value.targets.push_back(AliasTarget{source, expr, structural_location_for_expr(expr).value_or("")});
      return value;
    }
    if (const AliasBinding *binding = state.lookup(source)) {
      value.targets = binding->targets;
      value.may_be_unknown = binding->may_be_unknown;
      return value;
    }
  }
  value.may_be_unknown = true;
  return value;
}

AliasValue resolve_reference_value(const Expr *expr, const AliasState &state) {
  AliasValue value;
  expr = ignore_expr(expr);
  if (!expr) {
    value.may_be_unknown = true;
    return value;
  }
  if (const auto *unary = llvm::dyn_cast<UnaryOperator>(expr)) {
    if (unary->getOpcode() == UO_Deref) {
      if (const VarDecl *pointer = direct_var_ref(unary->getSubExpr())) {
        if (const AliasBinding *binding = state.lookup(pointer)) {
          value.targets = binding->targets;
          value.may_be_unknown = binding->may_be_unknown;
          return value;
        }
      }
      value.may_be_unknown = true;
      return value;
    }
  }
  if (const VarDecl *source = direct_var_ref(expr)) {
    if (source->getType()->isReferenceType()) {
      if (const AliasBinding *binding = state.lookup(source)) {
        value.targets = binding->targets;
        value.may_be_unknown = binding->may_be_unknown;
        return value;
      }
    }
  }
  if (auto ref = single_ref(expr)) {
    value.targets.push_back(alias_target_for_ref(*ref));
    return value;
  }
  value.may_be_unknown = true;
  return value;
}

struct ResolvedCallTargets {
  std::string dispatch_kind = "unknown";
  std::vector<const FunctionDecl *> declarations;
  std::vector<std::string> usrs;
  bool complete = false;
  std::vector<std::string> reasons;
};

bool function_target_type_matches(const CallExpr *call,
                                  const FunctionDecl *target,
                                  ASTContext &ast) {
  if (!call || !target) return false;
  QualType callable = call->getCallee()->getType();
  if (callable->isPointerType()) callable = callable->getPointeeType();
  if (callable->isReferenceType()) callable = callable.getNonReferenceType();
  return ast.hasSameType(callable.getCanonicalType(), target->getType().getCanonicalType());
}

ResolvedCallTargets resolve_call_targets(const CallExpr *call,
                                         const AliasState &aliases,
                                         ASTContext &ast) {
  ResolvedCallTargets result;
  if (!call) {
    result.reasons.push_back("missing_call_expression");
    return result;
  }
  const FunctionDecl *direct = call->getDirectCallee();
  bool qualified_member = false;
  if (const auto *member_expr =
          llvm::dyn_cast_or_null<MemberExpr>(call->getCallee()->IgnoreParenImpCasts())) {
    qualified_member = member_expr->hasQualifier();
  }
  const auto *member_call = llvm::dyn_cast<CXXMemberCallExpr>(call);
  const auto *method = llvm::dyn_cast_or_null<CXXMethodDecl>(direct);
  bool virtual_dispatch = method && method->isVirtual() && !qualified_member;
  if (direct) {
    const FunctionDecl *canonical = direct->getCanonicalDecl();
    std::string usr = usr_for_decl(canonical);
    result.dispatch_kind = virtual_dispatch
                               ? "virtual"
                               : (member_call ? "qualified_member" : "direct");
    if (!usr.empty()) {
      result.declarations.push_back(canonical);
      result.usrs.push_back(usr);
    }
    result.complete = !usr.empty() && !virtual_dispatch;
    if (virtual_dispatch) result.reasons.push_back("virtual_target_set_not_solved");
    if (usr.empty()) result.reasons.push_back("direct_callee_missing_usr");
    return result;
  }

  result.dispatch_kind = "function_pointer";
  AliasValue callable = resolve_pointer_value(call->getCallee(), aliases, ast);
  bool incompatible = false;
  for (const auto &target : callable.targets) {
    const auto *function = llvm::dyn_cast_or_null<FunctionDecl>(target.decl);
    if (!function || !function_target_type_matches(call, function, ast)) {
      incompatible = true;
      continue;
    }
    const FunctionDecl *canonical = function->getCanonicalDecl();
    std::string usr = usr_for_decl(canonical);
    if (usr.empty()) {
      incompatible = true;
      continue;
    }
    if (std::find(result.usrs.begin(), result.usrs.end(), usr) == result.usrs.end()) {
      result.usrs.push_back(usr);
      result.declarations.push_back(canonical);
    }
  }
  std::vector<size_t> order(result.usrs.size());
  std::iota(order.begin(), order.end(), 0);
  std::sort(order.begin(), order.end(), [&](size_t left, size_t right) {
    return result.usrs[left] < result.usrs[right];
  });
  std::vector<std::string> sorted_usrs;
  std::vector<const FunctionDecl *> sorted_declarations;
  for (size_t index : order) {
    sorted_usrs.push_back(result.usrs[index]);
    sorted_declarations.push_back(result.declarations[index]);
  }
  result.usrs = std::move(sorted_usrs);
  result.declarations = std::move(sorted_declarations);
  result.complete = !result.usrs.empty() && !callable.may_be_unknown && !incompatible;
  if (result.usrs.empty()) result.reasons.push_back("no_callable_target");
  if (callable.may_be_unknown) result.reasons.push_back("callable_target_may_be_unknown");
  if (incompatible) result.reasons.push_back("incompatible_callable_target");
  return result;
}

AliasValue resolve_pointer_value_with_calls(const Expr *expr,
                                            const AliasState &state,
                                            ASTContext &ast,
                                            const Context *context,
                                            size_t tu_id,
                                            const std::string &function_id) {
  const Expr *normalized = expr ? expr->IgnoreParenCasts() : nullptr;
  const auto *call = llvm::dyn_cast_or_null<CallExpr>(normalized);
  if (!call || !context || function_id.empty()) {
    return resolve_pointer_value(expr, state, ast);
  }
  auto range = range_for_stmt(call, ast.getSourceManager(), ast.getLangOpts(), *context);
  if (!range) return AliasValue{{}, true};
  std::string call_id = stable_id(
      "call", {std::to_string(tu_id), function_id, range_key(*range)});
  auto found = context->call_resolutions_by_id.find(call_id);
  if (found == context->call_resolutions_by_id.end()) return AliasValue{{}, true};
  AliasValue value;
  value.may_be_unknown = found->second.return_points_to_unknown ||
                         !found->second.target_set_complete;
  for (const auto &location : found->second.return_points_to) {
    if (location == "null") continue;
    if (location == "unknown") {
      value.may_be_unknown = true;
      continue;
    }
    value.targets.push_back(AliasTarget{nullptr, call, location});
  }
  return value;
}

void transfer_aliases_for_stmt(const Stmt *stmt,
                               AliasState &aliases,
                               ASTContext &ast,
                               const Context *context = nullptr,
                               size_t tu_id = 0,
                               const std::string &function_id = "") {
  if (!stmt) return;
  if (const auto *decl_stmt = llvm::dyn_cast<DeclStmt>(stmt)) {
    for (const Decl *decl : decl_stmt->decls()) {
      const auto *var = llvm::dyn_cast<VarDecl>(decl);
      if (!var) continue;
      if (var->getType()->isReferenceType()) {
        AliasValue value = var->hasInit() ? resolve_reference_value(var->getInit(), aliases)
                                          : AliasValue{{}, true};
        aliases.assign(var, AliasKind::Reference, value.targets, value.may_be_unknown);
      } else if (var->getType()->isPointerType()) {
        AliasValue value = var->hasInit()
                               ? resolve_pointer_value_with_calls(
                                     var->getInit(), aliases, ast, context, tu_id, function_id)
                               : AliasValue{{}, true};
        aliases.assign(var, AliasKind::Pointer, value.targets, value.may_be_unknown);
      }
    }
    return;
  }

  const auto *binary = llvm::dyn_cast<BinaryOperator>(stmt);
  if (!binary || !binary->isAssignmentOp()) return;
  const VarDecl *target = direct_var_ref(binary->getLHS());
  if (!target || !target->getType()->isPointerType()) return;
  AliasValue value = resolve_pointer_value_with_calls(
      binary->getRHS(), aliases, ast, context, tu_id, function_id);
  aliases.assign(target, AliasKind::Pointer, value.targets, value.may_be_unknown);
}

void write_diagnostic(Context &context,
                      size_t tu_id,
                      const std::string &severity,
                      const std::string &category,
                      const std::string &message,
                      const std::optional<RangeInfo> &range) {
  auto &out = *context.outputs;
  out.diagnostics << "{\"tu_id\":" << tu_id << ",\"severity\":" << json_string(severity)
                  << ",\"category\":" << json_string(category)
                  << ",\"message\":" << json_string(message)
                  << ",\"path\":" << (range ? json_string(range->path) : "null")
                  << ",\"relative_path\":" << (range ? json_opt(range->relative_path) : "null")
                  << ",\"range\":" << (range ? json_range(*range) : "null")
                  << ",\"collector\":" << json_string(kCollector)
                  << ",\"collection_status\":\"collected\"}\n";
  out.counts.diagnostics += 1;
}

std::string occurrence_id_for(size_t tu_id,
                              const std::string &role,
                              const ValueDecl *target,
                              const RangeInfo &range,
                              const ElementContext &element) {
  return stable_id("occurrence",
                   {std::to_string(tu_id), role, usr_for_decl(target), name_for_decl(target), range_key(range),
                    element.element_id});
}

std::string emit_occurrence(Context &context,
                            size_t tu_id,
                            const std::string &role,
                            const ValueDecl *target,
                            const Expr *expr,
                            const RangeInfo &range,
                            const ElementContext &element,
                            const std::string &confidence = "compiler_ast") {
  std::string usr = usr_for_decl(target);
  std::string name = name_for_decl(target);
  auto access_path = access_path_for_expr(expr);
  std::string occurrence_id = occurrence_id_for(tu_id, role, target, range, element);
  auto &out = *context.outputs;
  if (out.seen_occurrences.insert(occurrence_id).second) {
    out.symbol_occurrences
        << "{\"occurrence_id\":" << json_string(occurrence_id)
        << ",\"tu_id\":" << tu_id
        << ",\"role\":" << json_string(role)
        << ",\"target_usr\":" << (usr.empty() ? "null" : json_string(usr))
        << ",\"target_name\":" << (name.empty() ? "null" : json_string(name))
        << ",\"access_path\":" << json_opt(access_path)
        << ",\"enclosing_function_id\":" << json_string(element.function_id)
        << ",\"path\":" << json_string(range.path)
        << ",\"relative_path\":" << json_opt(range.relative_path)
        << ",\"range\":" << json_range(range)
        << ",\"confidence\":" << json_string(confidence)
        << ",\"cfg_block_id\":" << json_string(element.block_id)
        << ",\"cfg_element_id\":" << json_string(element.element_id)
        << ",\"collector\":" << json_string(kCollector)
        << ",\"collection_status\":\"collected\"}\n";
    out.counts.symbol_occurrences += 1;
  }

  std::string access_kind;
  if (role == "read") access_kind = llvm::isa<MemberExpr>(expr) ? "field_read" : "read";
  if (role == "write") access_kind = llvm::isa<MemberExpr>(expr) ? "field_write" : "write";
  if (role == "read_write") access_kind = "read_write";
  if (role == "address_taken") access_kind = "address_taken";
  if (!access_kind.empty()) {
    std::string access_id = stable_id("var_access", {occurrence_id});
    if (out.seen_var_accesses.insert(access_id).second) {
      out.var_accesses
          << "{\"access_id\":" << json_string(access_id)
          << ",\"occurrence_id\":" << json_string(occurrence_id)
          << ",\"tu_id\":" << tu_id
          << ",\"access_kind\":" << json_string(access_kind)
          << ",\"target_usr\":" << (usr.empty() ? "null" : json_string(usr))
          << ",\"target_name\":" << (name.empty() ? "null" : json_string(name))
          << ",\"access_path\":" << json_opt(access_path)
          << ",\"enclosing_function_id\":" << json_string(element.function_id)
          << ",\"path\":" << json_string(range.path)
          << ",\"relative_path\":" << json_opt(range.relative_path)
          << ",\"range\":" << json_range(range)
          << ",\"confidence\":" << json_string(confidence)
          << ",\"cfg_block_id\":" << json_string(element.block_id)
          << ",\"cfg_element_id\":" << json_string(element.element_id)
          << ",\"collector\":" << json_string(kCollector)
          << ",\"collection_status\":\"collected\"}\n";
      out.counts.var_accesses += 1;
    }
  }

  return occurrence_id;
}

std::string emit_decl_occurrence(Context &context,
                                 size_t tu_id,
                                 const std::string &role,
                                 const VarDecl *decl,
                                 const RangeInfo &range,
                                 const ElementContext &element) {
  std::string usr = usr_for_decl(decl);
  std::string name = name_for_decl(decl);
  std::optional<std::string> access_path;
  if (!name.empty()) access_path = name;
  std::string occurrence_id = occurrence_id_for(tu_id, role, decl, range, element);
  auto &out = *context.outputs;
  if (out.seen_occurrences.insert(occurrence_id).second) {
    out.symbol_occurrences
        << "{\"occurrence_id\":" << json_string(occurrence_id)
        << ",\"tu_id\":" << tu_id
        << ",\"role\":" << json_string(role)
        << ",\"target_usr\":" << (usr.empty() ? "null" : json_string(usr))
        << ",\"target_name\":" << (name.empty() ? "null" : json_string(name))
        << ",\"access_path\":" << json_opt(access_path)
        << ",\"enclosing_function_id\":" << json_string(element.function_id)
        << ",\"path\":" << json_string(range.path)
        << ",\"relative_path\":" << json_opt(range.relative_path)
        << ",\"range\":" << json_range(range)
        << ",\"confidence\":\"compiler_ast\""
        << ",\"cfg_block_id\":" << json_string(element.block_id)
        << ",\"cfg_element_id\":" << json_string(element.element_id)
        << ",\"collector\":" << json_string(kCollector)
        << ",\"collection_status\":\"collected\"}\n";
    out.counts.symbol_occurrences += 1;
  }
  std::string access_id = stable_id("var_access", {occurrence_id});
  if (out.seen_var_accesses.insert(access_id).second) {
    out.var_accesses
        << "{\"access_id\":" << json_string(access_id)
        << ",\"occurrence_id\":" << json_string(occurrence_id)
        << ",\"tu_id\":" << tu_id
        << ",\"access_kind\":\"write\""
        << ",\"target_usr\":" << (usr.empty() ? "null" : json_string(usr))
        << ",\"target_name\":" << (name.empty() ? "null" : json_string(name))
        << ",\"access_path\":" << json_opt(access_path)
        << ",\"enclosing_function_id\":" << json_string(element.function_id)
        << ",\"path\":" << json_string(range.path)
        << ",\"relative_path\":" << json_opt(range.relative_path)
        << ",\"range\":" << json_range(range)
        << ",\"confidence\":\"compiler_ast\""
        << ",\"cfg_block_id\":" << json_string(element.block_id)
        << ",\"cfg_element_id\":" << json_string(element.element_id)
        << ",\"collector\":" << json_string(kCollector)
        << ",\"collection_status\":\"collected\"}\n";
    out.counts.var_accesses += 1;
  }
  return occurrence_id;
}

std::string emit_synthetic_occurrence(Context &context,
                                      size_t tu_id,
                                      const std::string &role,
                                      const std::string &name,
                                      const RangeInfo &range,
                                      const ElementContext &element,
                                      const std::string &confidence) {
  std::string occurrence_id = stable_id(
      "occurrence",
      {std::to_string(tu_id), role, name, range_key(range), element.element_id});
  auto &out = *context.outputs;
  if (out.seen_occurrences.insert(occurrence_id).second) {
    out.symbol_occurrences
        << "{\"occurrence_id\":" << json_string(occurrence_id)
        << ",\"tu_id\":" << tu_id
        << ",\"role\":" << json_string(role)
        << ",\"target_usr\":null"
        << ",\"target_name\":" << json_string(name)
        << ",\"access_path\":null"
        << ",\"enclosing_function_id\":" << json_string(element.function_id)
        << ",\"path\":" << json_string(range.path)
        << ",\"relative_path\":" << json_opt(range.relative_path)
        << ",\"range\":" << json_range(range)
        << ",\"confidence\":" << json_string(confidence)
        << ",\"cfg_block_id\":" << json_string(element.block_id)
        << ",\"cfg_element_id\":" << json_string(element.element_id)
        << ",\"collector\":" << json_string(kCollector)
        << ",\"collection_status\":\"collected\"}\n";
    out.counts.symbol_occurrences += 1;
  }
  return occurrence_id;
}

void emit_flow_edge(Context &context,
                    size_t tu_id,
                    const std::string &kind,
                    const std::string &from_id,
                    const std::string &to_id,
                    const RangeInfo &range,
                    const ElementContext &element,
                    const std::string &confidence,
                    const std::string &call_id = "",
                    const std::string &summary_id = "") {
  std::string edge_id = stable_id(
      "flow_edge",
      {std::to_string(tu_id), kind, from_id, to_id, range_key(range), element.element_id});
  auto &out = *context.outputs;
  if (out.seen_flow_edges.insert(edge_id).second) {
    out.flow_edges
        << "{\"edge_id\":" << json_string(edge_id)
        << ",\"tu_id\":" << tu_id
        << ",\"kind\":" << json_string(kind)
        << ",\"from_occurrence_id\":" << json_string(from_id)
        << ",\"to_occurrence_id\":" << json_string(to_id)
        << ",\"evidence_path\":" << json_string(range.path)
        << ",\"evidence_relative_path\":" << json_opt(range.relative_path)
        << ",\"evidence_range\":" << json_range(range)
        << ",\"confidence\":" << json_string(confidence)
        << ",\"call_id\":" << (call_id.empty() ? "null" : json_string(call_id))
        << ",\"summary_id\":" << (summary_id.empty() ? "null" : json_string(summary_id))
        << ",\"cfg_block_id\":" << json_string(element.block_id)
        << ",\"cfg_element_id\":" << json_string(element.element_id)
        << ",\"collector\":" << json_string(kCollector)
        << ",\"collection_status\":\"collected\"}\n";
    out.counts.flow_edges += 1;
    if (kind == "def_use") out.counts.def_use_edges += 1;
  }
}

struct FlowSource {
  const Expr *expr = nullptr;
  const ValueDecl *decl = nullptr;
  bool is_member = false;
  std::string confidence = "syntactic_intra_procedural";
  std::string location_key;
};

struct ResolvedFlowSources {
  std::vector<FlowSource> sources;
  bool may_be_unknown = false;
};

const AliasBinding *pointer_binding_for_expr(const Expr *expr, const AliasState &aliases) {
  const VarDecl *pointer = direct_var_ref(expr);
  if (!pointer) return nullptr;
  const AliasBinding *binding = aliases.lookup(pointer);
  return binding && binding->kind == AliasKind::Pointer ? binding : nullptr;
}

const ValueDecl *display_decl_for_alias(const AliasTarget &target, const Expr *alias_expr) {
  return target.decl ? target.decl : direct_var_ref(alias_expr);
}

ResolvedFlowSources resolve_flow_sources(const Expr *expr, const AliasState &aliases) {
  ResolvedFlowSources resolved;
  if (!expr) return resolved;
  expr = ignore_expr(expr);

  if (const auto *subscript = llvm::dyn_cast_or_null<ArraySubscriptExpr>(expr)) {
    auto constant_index = constant_index_component(subscript->getIdx());
    std::string projection = "/index:" + constant_index.value_or("*");
    resolved.may_be_unknown = !constant_index.has_value();
    if (const AliasBinding *binding = pointer_binding_for_expr(subscript->getBase(), aliases)) {
      for (const auto &target : binding->targets) {
        if (target.location_key.empty()) continue;
        resolved.sources.push_back(
            FlowSource{expr, display_decl_for_alias(target, subscript->getBase()),
                       llvm::isa_and_nonnull<FieldDecl>(target.decl), "local_alias",
                       target.location_key + projection});
      }
      resolved.may_be_unknown = resolved.may_be_unknown || binding->may_be_unknown;
    } else {
      auto location = structural_location_for_expr(expr);
      auto refs = collect_refs(subscript->getBase());
      if (location && !refs.empty()) {
        resolved.sources.push_back(
            FlowSource{expr, refs.front().decl, refs.front().is_member,
                       "syntactic_intra_procedural", *location});
      } else {
        resolved.may_be_unknown = true;
      }
    }
    ResolvedFlowSources index_sources = resolve_flow_sources(subscript->getIdx(), aliases);
    for (auto &source : index_sources.sources) resolved.sources.push_back(std::move(source));
    resolved.may_be_unknown = resolved.may_be_unknown || index_sources.may_be_unknown;
    return resolved;
  }

  if (const auto *member = llvm::dyn_cast_or_null<MemberExpr>(expr)) {
    if (member->isArrow()) {
      if (const AliasBinding *binding = pointer_binding_for_expr(member->getBase(), aliases)) {
        std::string field = decl_key(member->getMemberDecl());
        for (const auto &target : binding->targets) {
          if (target.location_key.empty() || field.empty()) continue;
          resolved.sources.push_back(
              FlowSource{expr, member->getMemberDecl(), true, "local_alias",
                         target.location_key + "/field:" + field});
        }
        resolved.may_be_unknown = binding->may_be_unknown;
      } else {
        resolved.may_be_unknown = true;
      }
      return resolved;
    }
  }

  if (const auto *unary = llvm::dyn_cast_or_null<UnaryOperator>(expr)) {
    if (unary->getOpcode() == UO_Deref) {
      if (const AliasBinding *binding = pointer_binding_for_expr(unary->getSubExpr(), aliases)) {
        for (const auto &target : binding->targets) {
          resolved.sources.push_back(
              FlowSource{expr, display_decl_for_alias(target, unary->getSubExpr()),
                         llvm::isa_and_nonnull<FieldDecl>(target.decl), "local_alias", target.location_key});
        }
        resolved.may_be_unknown = binding->may_be_unknown;
      } else {
        resolved.may_be_unknown = true;
      }
      return resolved;
    }
  }

  for (const auto &ref : collect_refs(expr)) {
    const AliasBinding *binding = aliases.lookup(ref.decl);
    if (binding && binding->kind == AliasKind::Reference) {
      for (const auto &target : binding->targets) {
        resolved.sources.push_back(
            FlowSource{ref.expr, target.decl ? target.decl : ref.decl,
                       llvm::isa_and_nonnull<FieldDecl>(target.decl), "local_alias", target.location_key});
      }
      resolved.may_be_unknown = resolved.may_be_unknown || binding->may_be_unknown;
    } else {
      resolved.sources.push_back(
          FlowSource{ref.expr, ref.decl, ref.is_member, "syntactic_intra_procedural",
                     structural_location_for_expr(ref.expr).value_or("")});
    }
  }
  return resolved;
}

std::vector<FlowSource> resolve_flow_lvalue_targets(const Expr *expr,
                                                    const std::string &fallback_confidence,
                                                    const AliasState &aliases) {
  std::vector<FlowSource> targets;
  if (!expr) return targets;
  expr = ignore_expr(expr);

  if (const auto *subscript = llvm::dyn_cast_or_null<ArraySubscriptExpr>(expr)) {
    std::string projection = "/index:" + constant_index_component(subscript->getIdx()).value_or("*");
    if (const AliasBinding *binding = pointer_binding_for_expr(subscript->getBase(), aliases)) {
      for (const auto &target : binding->targets) {
        if (target.location_key.empty()) continue;
        targets.push_back(
            FlowSource{expr, display_decl_for_alias(target, subscript->getBase()),
                       llvm::isa_and_nonnull<FieldDecl>(target.decl), "local_alias",
                       target.location_key + projection});
      }
      return targets;
    }
    auto location = structural_location_for_expr(expr);
    auto refs = collect_refs(subscript->getBase());
    if (location && !refs.empty()) {
      targets.push_back(
          FlowSource{expr, refs.front().decl, refs.front().is_member,
                     fallback_confidence, *location});
    }
    return targets;
  }

  if (const auto *member = llvm::dyn_cast_or_null<MemberExpr>(expr)) {
    if (member->isArrow()) {
      if (const AliasBinding *binding = pointer_binding_for_expr(member->getBase(), aliases)) {
        std::string field = decl_key(member->getMemberDecl());
        for (const auto &target : binding->targets) {
          if (target.location_key.empty() || field.empty()) continue;
          targets.push_back(
              FlowSource{expr, member->getMemberDecl(), true, "local_alias",
                         target.location_key + "/field:" + field});
        }
      }
      return targets;
    }
  }

  if (const auto *unary = llvm::dyn_cast_or_null<UnaryOperator>(expr)) {
    if (unary->getOpcode() == UO_Deref) {
      if (const AliasBinding *binding = pointer_binding_for_expr(unary->getSubExpr(), aliases)) {
        for (const auto &target : binding->targets) {
          targets.push_back(
              FlowSource{expr, display_decl_for_alias(target, unary->getSubExpr()),
                         llvm::isa_and_nonnull<FieldDecl>(target.decl), "local_alias", target.location_key});
        }
      }
      return targets;
    }
  }

  auto refs = collect_refs(expr);
  if (refs.empty()) return targets;
  const auto &ref = refs.front();
  const AliasBinding *binding = aliases.lookup(ref.decl);
  if (binding && binding->kind == AliasKind::Reference) {
    for (const auto &target : binding->targets) {
      targets.push_back(
          FlowSource{ref.expr, target.decl, llvm::isa_and_nonnull<FieldDecl>(target.decl), "local_alias", target.location_key});
    }
    return targets;
  }
  targets.push_back(
      FlowSource{ref.expr, ref.decl, ref.is_member, fallback_confidence,
                 structural_location_for_expr(ref.expr).value_or("")});
  return targets;
}

bool flow_lvalue_may_be_unknown(const Expr *expr, const AliasState &aliases) {
  expr = ignore_expr(expr);
  if (const auto *subscript = llvm::dyn_cast_or_null<ArraySubscriptExpr>(expr)) {
    if (!constant_index_component(subscript->getIdx())) return true;
    const AliasBinding *binding = pointer_binding_for_expr(subscript->getBase(), aliases);
    return binding && binding->may_be_unknown;
  }
  if (const auto *member = llvm::dyn_cast_or_null<MemberExpr>(expr)) {
    if (member->isArrow()) {
      const AliasBinding *binding = pointer_binding_for_expr(member->getBase(), aliases);
      return !binding || binding->may_be_unknown;
    }
  }
  if (const auto *unary = llvm::dyn_cast_or_null<UnaryOperator>(expr)) {
    if (unary->getOpcode() == UO_Deref) {
      const AliasBinding *binding = pointer_binding_for_expr(unary->getSubExpr(), aliases);
      return !binding || binding->may_be_unknown;
    }
  }
  auto refs = collect_refs(expr);
  if (refs.empty()) return false;
  const AliasBinding *binding = aliases.lookup(refs.front().decl);
  return binding && binding->kind == AliasKind::Reference && binding->may_be_unknown;
}

std::optional<std::string> constant_index_component(const Expr *expr) {
  expr = ignore_expr(expr);
  if (const auto *literal = llvm::dyn_cast_or_null<IntegerLiteral>(expr)) {
    llvm::SmallString<32> value;
    literal->getValue().toString(value, 10, literal->getType()->isSignedIntegerType());
    return value.str().str();
  }
  if (const auto *character = llvm::dyn_cast_or_null<CharacterLiteral>(expr)) {
    return std::to_string(character->getValue());
  }
  if (const auto *unary = llvm::dyn_cast_or_null<UnaryOperator>(expr)) {
    if (unary->getOpcode() == UO_Minus) {
      auto value = constant_index_component(unary->getSubExpr());
      if (value) return "-" + *value;
    }
  }
  return std::nullopt;
}

std::optional<std::string> structural_location_for_expr(const Expr *expr) {
  expr = ignore_expr(expr);
  if (!expr) return std::nullopt;
  if (const auto *ref = llvm::dyn_cast<DeclRefExpr>(expr)) {
    std::string key = decl_key(ref->getDecl());
    if (key.empty()) return std::nullopt;
    if (const auto *var = llvm::dyn_cast<VarDecl>(ref->getDecl())) {
      return std::string(var->hasGlobalStorage() && !var->isLocalVarDeclOrParm() ? "global:" : "decl:") + key;
    }
    return "decl:" + key;
  }
  if (const auto *member = llvm::dyn_cast<MemberExpr>(expr)) {
    auto base = structural_location_for_expr(member->getBase());
    std::string field = decl_key(member->getMemberDecl());
    if (!base || field.empty()) return std::nullopt;
    return *base + "/field:" + field;
  }
  if (const auto *subscript = llvm::dyn_cast<ArraySubscriptExpr>(expr)) {
    auto base = structural_location_for_expr(subscript->getBase());
    if (!base) return std::nullopt;
    auto index = constant_index_component(subscript->getIdx());
    return *base + "/index:" + index.value_or("*");
  }
  if (llvm::isa<CXXThisExpr>(expr)) return std::string("this");
  return std::nullopt;
}

std::optional<std::string> location_key_for_source(const FlowSource &source) {
  if (!source.location_key.empty()) return source.location_key;
  if (auto structural = structural_location_for_expr(source.expr)) return structural;
  if (!source.decl) return std::nullopt;
  std::string key = decl_key(source.decl);
  if (key.empty()) return std::nullopt;
  if (const auto *var = llvm::dyn_cast<VarDecl>(source.decl)) {
    return std::string(var->hasGlobalStorage() && !var->isLocalVarDeclOrParm() ? "global:" : "decl:") + key;
  }
  return "decl:" + key;
}

std::optional<std::string> array_wildcard_location(const std::string &location) {
  size_t index = location.rfind("/index:");
  if (index == std::string::npos) return std::nullopt;
  return location.substr(0, index) + "/index:*";
}

std::optional<std::string> array_aggregate_location(const std::string &location) {
  size_t index = location.rfind("/index:");
  if (index == std::string::npos) return std::nullopt;
  return location.substr(0, index) + "/index:**";
}

bool is_unknown_index_location(const std::string &location) {
  auto wildcard = array_wildcard_location(location);
  return wildcard && *wildcard == location;
}

std::string abstract_location_kind(const std::string &location) {
  if (location.rfind("heap:", 0) == 0) return "heap";
  if (location.rfind("global:", 0) == 0) return "global";
  if (location.find("/index:*") != std::string::npos) return "array_unknown_index";
  if (location.find("/index:") != std::string::npos) return "array_constant_index";
  if (location.find("/field:") != std::string::npos) return "field";
  if (location.rfind("this", 0) == 0) return "this_object";
  return "declaration";
}

void emit_abstract_location(Context &context,
                            const std::string &location,
                            const RangeInfo &range,
                            const ElementContext &element,
                            const std::string &confidence) {
  std::string location_id = stable_id("abstract_location", {std::to_string(element.tu_id), element.function_id, location});
  auto &out = *context.outputs;
  if (!out.seen_abstract_locations.insert(location_id).second) return;
  std::string kind = abstract_location_kind(location);
  std::optional<std::string> unknown_reason = kind == "array_unknown_index"
                                                  ? std::optional<std::string>("non_constant_index")
                                                  : std::nullopt;
  out.abstract_locations
      << "{\"location_id\":" << json_string(location_id)
      << ",\"location_key\":" << json_string(location)
      << ",\"kind\":" << json_string(kind)
      << ",\"tu_id\":" << element.tu_id
      << ",\"enclosing_function_id\":" << json_string(element.function_id)
      << ",\"path\":" << json_string(range.path)
      << ",\"relative_path\":" << json_opt(range.relative_path)
      << ",\"range\":" << json_range(range)
      << ",\"confidence\":" << json_string(confidence)
      << ",\"unknown_reason\":" << json_opt(unknown_reason)
      << ",\"collector\":" << json_string(kCollector)
      << ",\"collection_status\":\"collected\"}\n";
  out.counts.abstract_locations += 1;
}

struct DefUseAccess {
  std::string location_key;
  std::string occurrence_id;
  const ValueDecl *decl = nullptr;
  const Expr *expr = nullptr;
  RangeInfo range;
  std::string role;
  bool declaration_occurrence = false;
};

struct DefUseDefinition {
  DefUseAccess access;
  bool strong = true;
};

struct DefUseEffects {
  std::vector<DefUseAccess> uses;
  std::vector<DefUseDefinition> definitions;
  bool may_be_unknown = false;
};

void add_unique_use(DefUseEffects &effects, DefUseAccess access) {
  auto found = std::find_if(effects.uses.begin(), effects.uses.end(), [&](const DefUseAccess &existing) {
    return existing.occurrence_id == access.occurrence_id && existing.location_key == access.location_key;
  });
  if (found == effects.uses.end()) effects.uses.push_back(std::move(access));
}

void add_unique_definition(DefUseEffects &effects, DefUseDefinition definition) {
  auto found = std::find_if(
      effects.definitions.begin(), effects.definitions.end(), [&](const DefUseDefinition &existing) {
        return existing.access.occurrence_id == definition.access.occurrence_id &&
               existing.access.location_key == definition.access.location_key;
      });
  if (found == effects.definitions.end()) effects.definitions.push_back(std::move(definition));
}

std::optional<DefUseAccess> access_for_source(Context &context,
                                              ASTContext &ast,
                                              const ElementContext &element,
                                              const FlowSource &source,
                                              const std::string &role) {
  auto location = location_key_for_source(source);
  auto range = range_for_stmt(source.expr, ast.getSourceManager(), ast.getLangOpts(), context);
  if (!location || !range) return std::nullopt;
  emit_abstract_location(context, *location, *range, element, source.confidence);
  return DefUseAccess{*location,
                      occurrence_id_for(element.tu_id, role, source.decl, *range, element),
                      source.decl,
                      source.expr,
                      *range,
                      role,
                      false};
}

void add_resolved_uses(DefUseEffects &effects,
                       Context &context,
                       ASTContext &ast,
                       const ElementContext &element,
                       const Expr *expr,
                       const AliasState &aliases) {
  ResolvedFlowSources resolved = resolve_flow_sources(expr, aliases);
  effects.may_be_unknown |= resolved.may_be_unknown;
  for (const auto &source : resolved.sources) {
    if (auto access = access_for_source(context, ast, element, source, "read")) {
      add_unique_use(effects, std::move(*access));
    }
  }
}

void add_target_effects(DefUseEffects &effects,
                        Context &context,
                        ASTContext &ast,
                        const ElementContext &element,
                        const Expr *expr,
                        const std::string &role,
                        const AliasState &aliases,
                        bool include_use) {
  std::vector<FlowSource> targets = resolve_flow_lvalue_targets(expr, "syntactic_intra_procedural", aliases);
  bool strong = targets.size() == 1 && !flow_lvalue_may_be_unknown(expr, aliases);
  for (const auto &target : targets) {
    auto access = access_for_source(context, ast, element, target, role);
    if (!access) continue;
    if (include_use) add_unique_use(effects, *access);
    DefUseAccess definition_access = *access;
    add_unique_definition(effects, DefUseDefinition{std::move(definition_access), strong});
    auto aggregate = array_aggregate_location(access->location_key);
    if (aggregate) {
      access->location_key = *aggregate;
      add_unique_definition(effects, DefUseDefinition{std::move(*access), false});
    }
  }
}

DefUseEffects collect_def_use_effects(Context &context,
                                      ASTContext &ast,
                                      const ElementContext &element,
                                      const Stmt *stmt,
                                      const AliasState &aliases) {
  DefUseEffects effects;
  if (!stmt) return effects;

  if (const auto *decl_stmt = llvm::dyn_cast<DeclStmt>(stmt)) {
    for (const Decl *decl : decl_stmt->decls()) {
      const auto *var = llvm::dyn_cast<VarDecl>(decl);
      if (!var || !var->hasInit() || !var->isLocalVarDeclOrParm()) continue;
      add_resolved_uses(effects, context, ast, element, var->getInit(), aliases);
      auto range = range_for_decl(var, ast.getSourceManager(), ast.getLangOpts(), context);
      std::string location = decl_key(var);
      if (!range || location.empty()) continue;
      location = "decl:" + location;
      emit_abstract_location(context, location, *range, element, "syntactic_intra_procedural");
      DefUseAccess access{location,
                          occurrence_id_for(element.tu_id, "write", var, *range, element),
                          var,
                          nullptr,
                          *range,
                          "write",
                          true};
      add_unique_definition(effects, DefUseDefinition{std::move(access), true});
    }
    return effects;
  }

  if (const auto *compound = llvm::dyn_cast<CompoundAssignOperator>(stmt)) {
    add_target_effects(effects, context, ast, element, compound->getLHS(), "read_write", aliases, true);
    add_resolved_uses(effects, context, ast, element, compound->getRHS(), aliases);
    return effects;
  }

  if (const auto *binary = llvm::dyn_cast<BinaryOperator>(stmt)) {
    if (binary->isAssignmentOp()) {
      add_resolved_uses(effects, context, ast, element, binary->getRHS(), aliases);
      add_target_effects(effects, context, ast, element, binary->getLHS(), "write", aliases, false);
      return effects;
    }
  }

  if (const auto *unary = llvm::dyn_cast<UnaryOperator>(stmt)) {
    if (unary->isIncrementDecrementOp()) {
      add_target_effects(effects, context, ast, element, unary->getSubExpr(), "read_write", aliases, true);
      return effects;
    }
  }

  if (const auto *ret = llvm::dyn_cast<ReturnStmt>(stmt)) {
    add_resolved_uses(effects, context, ast, element, ret->getRetValue(), aliases);
    return effects;
  }

  if (const auto *call = llvm::dyn_cast<CallExpr>(stmt)) {
    for (const Expr *argument : call->arguments()) {
      add_resolved_uses(effects, context, ast, element, argument, aliases);
    }
    return effects;
  }

  if (const auto *expr = llvm::dyn_cast<Expr>(stmt)) {
    add_resolved_uses(effects, context, ast, element, expr, aliases);
  } else {
    for (const auto &ref : collect_refs(stmt)) {
      add_resolved_uses(effects, context, ast, element, ref.expr, aliases);
    }
  }
  return effects;
}

struct DefState {
  std::unordered_map<std::string, std::unordered_set<std::string>> definitions;

  static DefState join(const std::vector<const DefState *> &predecessors) {
    DefState joined;
    for (const DefState *state : predecessors) {
      for (const auto &[location, incoming] : state->definitions) {
        auto &target = joined.definitions[location];
        target.insert(incoming.begin(), incoming.end());
      }
    }
    return joined;
  }

  bool same_as(const DefState &other) const {
    return definitions == other.definitions;
  }

  const std::unordered_set<std::string> *lookup(const std::string &location) const {
    auto found = definitions.find(location);
    return found == definitions.end() ? nullptr : &found->second;
  }

  void apply(const DefUseDefinition &definition) {
    auto &current = definitions[definition.access.location_key];
    if (definition.strong) current.clear();
    current.insert(definition.access.occurrence_id);
  }
};

void apply_definitions(const DefUseEffects &effects, DefState &state) {
  for (const auto &definition : effects.definitions) state.apply(definition);
}

struct SummaryState {
  std::unordered_map<std::string, std::unordered_set<std::string>> dependencies;

  static SummaryState join(const std::vector<const SummaryState *> &predecessors) {
    SummaryState joined;
    for (const SummaryState *state : predecessors) {
      for (const auto &[location, incoming] : state->dependencies) {
        auto &target = joined.dependencies[location];
        target.insert(incoming.begin(), incoming.end());
      }
    }
    return joined;
  }

  bool same_as(const SummaryState &other) const {
    return dependencies == other.dependencies;
  }

  const std::unordered_set<std::string> *lookup(const std::string &location) const {
    auto found = dependencies.find(location);
    return found == dependencies.end() ? nullptr : &found->second;
  }

  void apply(const DefUseDefinition &definition,
             const std::unordered_set<std::string> &incoming) {
    auto &current = dependencies[definition.access.location_key];
    if (definition.strong) current.clear();
    current.insert(incoming.begin(), incoming.end());
  }
};

struct SummaryCallConstraint {
  std::string call_id;
  std::string callee_usr;
  std::vector<std::string> candidate_callee_usrs;
  std::string dispatch_kind = "unknown";
  bool target_set_complete = false;
  std::vector<std::string> resolution_reasons;
  std::vector<std::unordered_set<std::string>> argument_dependencies;
  std::vector<std::unordered_set<std::string>> argument_locations;
  std::unordered_set<std::string> receiver_dependencies;
  std::unordered_set<std::string> receiver_locations;
  bool unresolved = false;
};

struct SummaryCollector {
  std::unordered_set<std::string> return_dependencies;
  std::unordered_set<std::string> return_points_to;
  bool return_points_to_unknown = false;
  std::unordered_map<std::string, std::unordered_set<std::string>> write_dependencies;
  std::unordered_map<std::string, SummaryCallConstraint> calls;
};

void add_dependencies(std::unordered_set<std::string> &target,
                      const std::unordered_set<std::string> &source) {
  target.insert(source.begin(), source.end());
}

std::vector<std::string> sorted_dependencies(const std::unordered_set<std::string> &values) {
  std::vector<std::string> sorted(values.begin(), values.end());
  std::sort(sorted.begin(), sorted.end());
  return sorted;
}

void write_json_string_array(std::ostream &out, const std::unordered_set<std::string> &values) {
  std::vector<std::string> sorted = sorted_dependencies(values);
  out << "[";
  for (size_t i = 0; i < sorted.size(); ++i) {
    if (i) out << ",";
    out << json_string(sorted[i]);
  }
  out << "]";
}

void emit_explicit_def_use_occurrence(Context &context,
                                      const DefUseAccess &access,
                                      const ElementContext &element) {
  auto &out = *context.outputs;
  if (!out.seen_occurrences.insert(access.occurrence_id).second) return;
  std::string usr = usr_for_decl(access.decl);
  std::string name = name_for_decl(access.decl);
  if (name.empty()) name = access.location_key;
  out.symbol_occurrences
      << "{\"occurrence_id\":" << json_string(access.occurrence_id)
      << ",\"tu_id\":" << element.tu_id
      << ",\"role\":" << json_string(access.role)
      << ",\"target_usr\":" << (usr.empty() ? "null" : json_string(usr))
      << ",\"target_name\":" << json_string(name)
      << ",\"access_path\":" << json_string(access.location_key)
      << ",\"enclosing_function_id\":" << json_string(element.function_id)
      << ",\"path\":" << json_string(access.range.path)
      << ",\"relative_path\":" << json_opt(access.range.relative_path)
      << ",\"range\":" << json_range(access.range)
      << ",\"confidence\":\"interprocedural_summary\""
      << ",\"cfg_block_id\":" << json_string(element.block_id)
      << ",\"cfg_element_id\":" << json_string(element.element_id)
      << ",\"collector\":" << json_string(kCollector)
      << ",\"collection_status\":\"collected\"}\n";
  out.counts.symbol_occurrences += 1;
}

void emit_def_use_access(Context &context,
                         const DefUseAccess &access,
                         const ElementContext &element) {
  if (access.declaration_occurrence) {
    if (const auto *decl = llvm::dyn_cast<VarDecl>(access.decl)) {
      emit_decl_occurrence(context, element.tu_id, access.role, decl, access.range, element);
    }
    return;
  }
  std::string regular_id = occurrence_id_for(element.tu_id, access.role, access.decl, access.range, element);
  if (access.occurrence_id != regular_id) {
    emit_explicit_def_use_occurrence(context, access, element);
    return;
  }
  emit_occurrence(context, element.tu_id, access.role, access.decl, access.expr, access.range, element);
}

void emit_def_use_edges(Context &context,
                        const DefUseEffects &effects,
                        DefState &state,
                        std::unordered_set<std::string> &emitted_use_sites,
                        const RangeInfo &element_range,
                        const ElementContext &element) {
  for (const auto &use : effects.uses) {
    std::string use_site = use.location_key + "|" + use.role + "|" + range_key(use.range);
    if (!emitted_use_sites.insert(use_site).second) continue;
    emit_def_use_access(context, use, element);
    std::unordered_set<std::string> reaching_ids;
    auto wildcard = array_wildcard_location(use.location_key);
    if (wildcard && is_unknown_index_location(use.location_key)) {
      if (auto aggregate = array_aggregate_location(use.location_key)) {
        if (const auto *reaching = state.lookup(*aggregate)) {
          reaching_ids.insert(reaching->begin(), reaching->end());
        }
      }
    } else {
      if (const auto *reaching = state.lookup(use.location_key)) {
        reaching_ids.insert(reaching->begin(), reaching->end());
      }
      if (wildcard) {
        if (const auto *reaching = state.lookup(*wildcard)) {
          reaching_ids.insert(reaching->begin(), reaching->end());
        }
      }
    }
    std::vector<std::string> ordered(reaching_ids.begin(), reaching_ids.end());
    std::sort(ordered.begin(), ordered.end());
    for (const auto &definition_id : ordered) {
      emit_flow_edge(context, element.tu_id, "def_use", definition_id, use.occurrence_id, element_range, element,
                     "cfg_reaching_definition");
    }
  }
  for (const auto &definition : effects.definitions) {
    emit_def_use_access(context, definition.access, element);
  }
  apply_definitions(effects, state);
}

class FlowExtractor {
 public:
  FlowExtractor(Context &context,
                ASTContext &ast,
                const ElementContext &element,
                const RangeInfo &element_range,
                const AliasState &aliases)
      : context_(context), ast_(ast), element_(element), element_range_(element_range), aliases_(aliases) {}

  void process(const Stmt *stmt) {
    if (!stmt) return;
    if (const auto *decl_stmt = llvm::dyn_cast<DeclStmt>(stmt)) {
      process_decl_stmt(decl_stmt);
    }
    if (const auto *binary = llvm::dyn_cast<BinaryOperator>(stmt)) {
      if (binary->isAssignmentOp()) process_assignment(binary->getLHS(), binary->getRHS(), "write");
    }
    if (const auto *compound = llvm::dyn_cast<CompoundAssignOperator>(stmt)) {
      process_assignment(compound->getLHS(), compound->getRHS(), "read_write");
    }
    if (const auto *ret = llvm::dyn_cast<ReturnStmt>(stmt)) {
      process_return(ret);
    }
    if (const auto *call = llvm::dyn_cast<CallExpr>(stmt)) {
      process_call(call);
    }
    if (const auto *unary = llvm::dyn_cast<UnaryOperator>(stmt)) {
      process_unary(unary);
    }
    emit_generic_reads(stmt);
  }

 private:
  void process_decl_stmt(const DeclStmt *stmt) {
    for (const Decl *decl : stmt->decls()) {
      const auto *var = llvm::dyn_cast<VarDecl>(decl);
      if (!var || !var->hasInit()) continue;
      auto decl_range = range_for_decl(var, ast_.getSourceManager(), ast_.getLangOpts(), context_);
      if (!decl_range) continue;
      std::string to_id = emit_decl_occurrence(context_, element_.tu_id, "write", var, *decl_range, element_);
      ResolvedFlowSources resolved = resolve_sources(var->getInit());
      for (const auto &source : resolved.sources) {
        auto ref_range = range_for_stmt(source.expr, ast_.getSourceManager(), ast_.getLangOpts(), context_);
        if (!ref_range) continue;
        std::string from_id =
            emit_occurrence(context_, element_.tu_id, "read", source.decl, source.expr, *ref_range, element_,
                            source.confidence);
        emit_flow_edge(context_, element_.tu_id, "initializer", from_id, to_id, element_range_, element_,
                       source.confidence);
      }
      if (resolved.may_be_unknown) emit_conservative_escape_for_refs(var->getInit());
    }
  }

  void process_assignment(const Expr *lhs, const Expr *rhs, const std::string &lhs_role) {
    std::vector<FlowSource> targets = resolve_lvalue_targets(lhs, "syntactic_intra_procedural");
    ResolvedFlowSources resolved_sources = resolve_sources(rhs);
    if (targets.empty() || resolved_sources.sources.empty()) {
      if (lvalue_may_be_unknown(lhs)) {
        emit_conservative_escape_for_refs(lhs);
        emit_conservative_escape_for_refs(rhs);
      } else if (resolved_sources.may_be_unknown) {
        emit_conservative_escape_for_refs(rhs);
      }
      return;
    }
    for (const auto &target : targets) {
      auto lhs_range = range_for_stmt(target.expr, ast_.getSourceManager(), ast_.getLangOpts(), context_);
      if (!lhs_range) continue;
      std::string to_id = emit_occurrence(context_, element_.tu_id, lhs_role, target.decl, target.expr, *lhs_range,
                                          element_, target.confidence);
      for (const auto &source : resolved_sources.sources) {
        auto rhs_range = range_for_stmt(source.expr, ast_.getSourceManager(), ast_.getLangOpts(), context_);
        if (!rhs_range) continue;
        std::string from_id =
            emit_occurrence(context_, element_.tu_id, "read", source.decl, source.expr, *rhs_range, element_,
                            source.confidence);
        std::string confidence =
            target.confidence == "local_alias" || source.confidence == "local_alias"
                ? "local_alias"
                : "syntactic_intra_procedural";
        emit_flow_edge(context_, element_.tu_id, "assignment", from_id, to_id, element_range_, element_,
                       confidence);
        if (target.is_member) {
          emit_flow_edge(context_, element_.tu_id, "field_access", from_id, to_id, element_range_, element_,
                         confidence);
        }
      }
    }
    if (resolved_sources.may_be_unknown || lvalue_may_be_unknown(lhs)) {
      emit_conservative_escape_for_refs(lhs);
      emit_conservative_escape_for_refs(rhs);
    }
  }

  void process_return(const ReturnStmt *stmt) {
    const Expr *value = stmt->getRetValue();
    if (!value) return;
    std::string to_id = emit_synthetic_occurrence(context_, element_.tu_id, "return", "__return", element_range_,
                                                  element_, "syntactic_intra_procedural");
    ResolvedFlowSources resolved = resolve_sources(value);
    for (const auto &source : resolved.sources) {
      auto ref_range = range_for_stmt(source.expr, ast_.getSourceManager(), ast_.getLangOpts(), context_);
      if (!ref_range) continue;
      std::string from_id =
          emit_occurrence(context_, element_.tu_id, "read", source.decl, source.expr, *ref_range, element_,
                          source.confidence);
      emit_flow_edge(context_, element_.tu_id, "return_value", from_id, to_id, element_range_, element_,
                     source.confidence);
    }
    if (resolved.may_be_unknown) emit_conservative_escape_for_refs(value);
  }

  void process_call(const CallExpr *stmt) {
    auto call_range = range_for_stmt(stmt, ast_.getSourceManager(), ast_.getLangOpts(), context_);
    if (!call_range) return;
    std::string call_id = stable_id(
        "call", {std::to_string(element_.tu_id), element_.function_id, range_key(*call_range)});
    bool has_result = !stmt->getType()->isVoidType();
    std::string call_occurrence_id = emit_synthetic_occurrence(
        context_, element_.tu_id, "call", has_result ? "__call_result" : "__call", *call_range,
        element_, "compiler_ast");
    std::vector<std::string> arg_ids;
    std::vector<std::vector<std::string>> arg_groups;
    for (const Expr *arg : stmt->arguments()) {
      std::vector<std::string> arg_group;
      ResolvedFlowSources resolved = resolve_sources(arg);
      for (const auto &source : resolved.sources) {
        auto ref_range = range_for_stmt(source.expr, ast_.getSourceManager(), ast_.getLangOpts(), context_);
        if (!ref_range) continue;
        std::string arg_id =
            emit_occurrence(context_, element_.tu_id, "read", source.decl, source.expr, *ref_range, element_,
                            source.confidence);
        arg_ids.push_back(arg_id);
        arg_group.push_back(arg_id);
        emit_flow_edge(context_, element_.tu_id, "call_argument", arg_id, call_occurrence_id, *call_range,
                       element_, source.confidence, call_id);
      }
      arg_groups.push_back(std::move(arg_group));
      if (resolved.may_be_unknown) emit_conservative_escape_for_refs(arg);
    }

    std::vector<std::string> receiver_ids;
    const auto *member_call = llvm::dyn_cast<CXXMemberCallExpr>(stmt);
    if (member_call) {
      if (const Expr *receiver = member_call->getImplicitObjectArgument()) {
        ResolvedFlowSources resolved = resolve_sources(receiver);
        for (const auto &source : resolved.sources) {
          auto ref_range = range_for_stmt(source.expr, ast_.getSourceManager(), ast_.getLangOpts(), context_);
          if (!ref_range) continue;
          std::string receiver_id =
              emit_occurrence(context_, element_.tu_id, "read", source.decl, source.expr, *ref_range,
                              element_, source.confidence);
          receiver_ids.push_back(receiver_id);
          emit_flow_edge(context_, element_.tu_id, "call_argument", receiver_id, call_occurrence_id,
                         *call_range, element_, source.confidence, call_id);
        }
        if (resolved.may_be_unknown) emit_conservative_escape_for_refs(receiver);
      }
    }

    ResolvedCallTargets targets = resolve_call_targets(stmt, aliases_, ast_);
    std::string dispatch_kind = targets.dispatch_kind;
    bool target_set_complete = targets.complete;
    std::vector<std::string> candidate_callee_usrs = targets.usrs;
    std::vector<std::string> resolution_reasons = targets.reasons;
    std::string callee_usr = target_set_complete && candidate_callee_usrs.size() == 1
                                 ? candidate_callee_usrs.front()
                                 : "";
    std::string callee_name = targets.declarations.size() == 1
                                  ? name_for_decl(targets.declarations.front())
                                  : name_for_decl(stmt->getDirectCallee());
    auto solved_call = context_.call_resolutions_by_id.find(call_id);
    if (solved_call != context_.call_resolutions_by_id.end()) {
      dispatch_kind = solved_call->second.dispatch_kind;
      candidate_callee_usrs = solved_call->second.candidate_callee_usrs;
      target_set_complete = solved_call->second.target_set_complete;
      resolution_reasons = solved_call->second.resolution_reasons;
      callee_usr = target_set_complete && candidate_callee_usrs.size() == 1
                       ? candidate_callee_usrs.front()
                       : "";
    }

    auto &out = *context_.outputs;
    if (out.seen_call_facts.insert(call_id).second) {
      out.call_facts << "{\"call_id\":" << json_string(call_id)
                     << ",\"tu_id\":" << element_.tu_id
                     << ",\"callee_usr\":" << (callee_usr.empty() ? "null" : json_string(callee_usr))
                     << ",\"callee_name\":" << (callee_name.empty() ? "null" : json_string(callee_name))
                     << ",\"dispatch_kind\":" << json_string(dispatch_kind)
                     << ",\"candidate_callee_usrs\":[";
      for (size_t i = 0; i < candidate_callee_usrs.size(); ++i) {
        if (i) out.call_facts << ",";
        out.call_facts << json_string(candidate_callee_usrs[i]);
      }
      out.call_facts << "],\"target_set_complete\":" << (target_set_complete ? "true" : "false")
                     << ",\"resolution_reasons\":[";
      for (size_t i = 0; i < resolution_reasons.size(); ++i) {
        if (i) out.call_facts << ",";
        out.call_facts << json_string(resolution_reasons[i]);
      }
      out.call_facts << "],\"enclosing_function_id\":" << json_string(element_.function_id)
                     << ",\"argument_occurrence_ids\":[";
      for (size_t i = 0; i < arg_ids.size(); ++i) {
        if (i) out.call_facts << ",";
        out.call_facts << json_string(arg_ids[i]);
      }
      out.call_facts << "],\"argument_occurrence_groups\":[";
      for (size_t i = 0; i < arg_groups.size(); ++i) {
        if (i) out.call_facts << ",";
        out.call_facts << "[";
        for (size_t j = 0; j < arg_groups[i].size(); ++j) {
          if (j) out.call_facts << ",";
          out.call_facts << json_string(arg_groups[i][j]);
        }
        out.call_facts << "]";
      }
      out.call_facts << "],\"receiver_occurrence_ids\":[";
      for (size_t i = 0; i < receiver_ids.size(); ++i) {
        if (i) out.call_facts << ",";
        out.call_facts << json_string(receiver_ids[i]);
      }
      out.call_facts << "],\"result_occurrence_id\":"
                     << (has_result ? json_string(call_occurrence_id) : "null")
                     << ",\"path\":" << json_string(call_range->path)
                     << ",\"relative_path\":" << json_opt(call_range->relative_path)
                     << ",\"range\":" << json_range(*call_range)
                     << ",\"confidence\":\"compiler_ast\""
                     << ",\"cfg_block_id\":" << json_string(element_.block_id)
                     << ",\"cfg_element_id\":" << json_string(element_.element_id)
                     << ",\"collector\":" << json_string(kCollector)
                     << ",\"collection_status\":\"collected\"}\n";
      out.counts.call_facts += 1;
    }
  }

  void process_unary(const UnaryOperator *stmt) {
    if (stmt->getOpcode() != UO_AddrOf) return;
    std::string escape_id = emit_synthetic_occurrence(context_, element_.tu_id, "unknown", "__escape", element_range_,
                                                      element_, "conservative_unknown");
    for (const auto &ref : collect_refs(stmt->getSubExpr())) {
      auto ref_range = range_for_stmt(ref.expr, ast_.getSourceManager(), ast_.getLangOpts(), context_);
      if (!ref_range) continue;
      std::string from_id =
          emit_occurrence(context_, element_.tu_id, "address_taken", ref.decl, ref.expr, *ref_range, element_,
                          "conservative_unknown");
      emit_flow_edge(context_, element_.tu_id, "conservative_escape", from_id, escape_id, element_range_, element_,
                     "conservative_unknown");
    }
  }

  void emit_generic_reads(const Stmt *stmt) {
    for (const auto &ref : collect_refs(stmt)) {
      auto ref_range = range_for_stmt(ref.expr, ast_.getSourceManager(), ast_.getLangOpts(), context_);
      if (!ref_range) continue;
      emit_occurrence(context_, element_.tu_id, "read", ref.decl, ref.expr, *ref_range, element_);
    }
  }

  ResolvedFlowSources resolve_sources(const Expr *expr) const {
    return resolve_flow_sources(expr, aliases_);
  }

  std::vector<FlowSource> resolve_lvalue_targets(const Expr *expr,
                                                 const std::string &fallback_confidence) const {
    return resolve_flow_lvalue_targets(expr, fallback_confidence, aliases_);
  }

  bool lvalue_may_be_unknown(const Expr *expr) const {
    return flow_lvalue_may_be_unknown(expr, aliases_);
  }

  void emit_conservative_escape_for_refs(const Stmt *stmt) {
    auto refs = collect_refs(stmt);
    if (refs.empty()) return;
    std::string escape_id = emit_synthetic_occurrence(context_, element_.tu_id, "unknown", "__escape", element_range_,
                                                      element_, "conservative_unknown");
    for (const auto &ref : refs) {
      auto ref_range = range_for_stmt(ref.expr, ast_.getSourceManager(), ast_.getLangOpts(), context_);
      if (!ref_range) continue;
      std::string from_id =
          emit_occurrence(context_, element_.tu_id, "unknown", ref.decl, ref.expr, *ref_range, element_,
                          "conservative_unknown");
      emit_flow_edge(context_, element_.tu_id, "conservative_escape", from_id, escape_id, element_range_, element_,
                     "conservative_unknown");
    }
  }

  Context &context_;
  ASTContext &ast_;
  ElementContext element_;
  RangeInfo element_range_;
  const AliasState &aliases_;
};

class FunctionVisitor {
 public:
  FunctionVisitor(Context &context, ASTContext &ast, size_t tu_id)
      : context_(context), ast_(ast), tu_id_(tu_id) {}

  void traverse_decl(Decl *decl) {
    if (!decl) return;
    if (auto *template_decl = llvm::dyn_cast<FunctionTemplateDecl>(decl)) {
      return;
    }
    if (auto *function = llvm::dyn_cast<FunctionDecl>(decl)) {
      if (auto *method = llvm::dyn_cast<CXXMethodDecl>(function)) emit_method_hierarchy(method);
      process_function(function);
      return;
    }
    if (auto *context = llvm::dyn_cast<DeclContext>(decl)) {
      for (Decl *child : context->decls()) {
        traverse_decl(child);
      }
    }
  }

 private:
  void emit_method_hierarchy(const CXXMethodDecl *method) {
    if (!method) return;
    std::string method_usr = usr_for_decl(method->getCanonicalDecl());
    std::string record_usr = usr_for_decl(method->getParent()->getCanonicalDecl());
    if (method_usr.empty() || record_usr.empty()) return;
    auto &out = *context_.outputs;
    std::vector<std::string> overridden;
    for (auto it = method->begin_overridden_methods(); it != method->end_overridden_methods(); ++it) {
      std::string usr = usr_for_decl((*it)->getCanonicalDecl());
      if (!usr.empty()) overridden.push_back(usr);
    }
    std::sort(overridden.begin(), overridden.end());
    overridden.erase(std::unique(overridden.begin(), overridden.end()), overridden.end());
    bool is_final = method->hasAttr<FinalAttr>() || method->getParent()->hasAttr<FinalAttr>();
    out.method_hierarchy << "{\"method_usr\":" << json_string(method_usr)
                         << ",\"record_usr\":" << json_string(record_usr)
                         << ",\"overridden_method_usrs\":[";
    for (size_t i = 0; i < overridden.size(); ++i) {
      if (i) out.method_hierarchy << ",";
      out.method_hierarchy << json_string(overridden[i]);
    }
    out.method_hierarchy << "],\"is_virtual\":" << (method->isVirtual() ? "true" : "false")
                         << ",\"is_pure\":" << (method->isPure() ? "true" : "false")
                         << ",\"is_final\":" << (is_final ? "true" : "false")
                         << ",\"has_body\":" << (method->hasBody() ? "true" : "false")
                         << "}\n";
    out.counts.method_hierarchy += 1;
  }

  void process_function(FunctionDecl *decl) {
    if (!decl || !decl->hasBody() || !decl->isThisDeclarationADefinition()) return;
    if (decl->isDependentContext() || decl->getTemplatedKind() != FunctionDecl::TK_NonTemplate) return;
    auto function_range = range_for_decl(decl, ast_.getSourceManager(), ast_.getLangOpts(), context_);
    if (!function_range) return;
    if (!context_.summary_only && !context_.fact_owner_by_path.empty()) {
      auto owner = context_.fact_owner_by_path.find(absolute_path(function_range->path));
      if (owner != context_.fact_owner_by_path.end() && owner->second != tu_id_) return;
    }

    std::string usr = usr_for_decl(decl);
    std::string qualified_name = decl->getQualifiedNameAsString();
    std::string function_id = stable_id("function", {std::to_string(tu_id_), usr, qualified_name, range_key(*function_range)});
    auto &out = *context_.outputs;
    if (out.seen_functions.insert(function_id).second) {
      out.functions << "{\"function_id\":" << json_string(function_id)
                    << ",\"tu_id\":" << tu_id_
                    << ",\"usr\":" << (usr.empty() ? "null" : json_string(usr))
                    << ",\"qualified_name\":" << (qualified_name.empty() ? "null" : json_string(qualified_name))
                    << ",\"display_name\":" << json_string(display_name_for_function(decl))
                    << ",\"path\":" << json_string(function_range->path)
                    << ",\"relative_path\":" << json_opt(function_range->relative_path)
                    << ",\"range\":" << json_range(*function_range)
                    << ",\"parameter_usrs\":[";
      for (unsigned i = 0; i < decl->getNumParams(); ++i) {
        if (i) out.functions << ",";
        out.functions << json_string(usr_for_decl(decl->getParamDecl(i)));
      }
      out.functions << "],\"collector\":" << json_string(kCollector)
                    << ",\"collection_status\":\"collected\"}\n";
      out.counts.functions += 1;
    }

    CFG::BuildOptions options;
    options.AddImplicitDtors = true;
    options.AddTemporaryDtors = true;
    options.AddInitializers = true;
    options.AddCXXDefaultInitExprInCtors = true;
    options.AddRichCXXConstructors = true;
    options.AddLoopExit = true;
    options.setAllAlwaysAdd();
    std::unique_ptr<CFG> cfg = CFG::buildCFG(decl, decl->getBody(), &ast_, options);
    if (!cfg) {
      write_diagnostic(context_, tu_id_, "warning", "cfg_build_failed",
                       "Clang CFG::buildCFG returned null for " + qualified_name, function_range);
      return;
    }

    std::vector<AliasState> block_inputs;
    if (!compute_alias_states(decl, function_id, *cfg, block_inputs)) return;
    if (!compute_and_emit_summary(decl, function_id, usr, *function_range, *cfg, block_inputs)) return;
    if (context_.summary_only) return;
    std::vector<DefState> definition_inputs;
    if (!compute_definition_states(function_id, *cfg, block_inputs, definition_inputs)) return;

    for (const CFGBlock *block : *cfg) {
      emit_block_and_elements(function_id, block, *function_range, block_inputs[block->getBlockID()],
                              definition_inputs[block->getBlockID()]);
    }
    for (const CFGBlock *block : *cfg) {
      emit_edges(function_id, block, *function_range);
    }

  }

  bool compute_alias_states(const FunctionDecl *decl,
                            const std::string &function_id,
                            const CFG &cfg,
                            std::vector<AliasState> &block_inputs) {
    AliasState seed;
    for (unsigned i = 0; i < decl->getNumParams(); ++i) {
      const ParmVarDecl *parameter = decl->getParamDecl(i);
      QualType type = parameter->getType();
      if (!type->isPointerType() && !type->isReferenceType()) continue;
      AliasKind kind = type->isReferenceType() ? AliasKind::Reference : AliasKind::Pointer;
      seed.assign(parameter, kind,
                  {AliasTarget{parameter, nullptr, "param_pointee:" + std::to_string(i)}}, false);
    }
    const size_t block_count = cfg.getNumBlockIDs();
    block_inputs.assign(block_count, AliasState{});
    std::vector<AliasState> block_outputs(block_count);
    std::vector<bool> reachable(block_count, false);
    std::vector<bool> queued(block_count, false);
    std::deque<const CFGBlock *> worklist;
    const CFGBlock *entry = &cfg.getEntry();
    worklist.push_back(entry);
    queued[entry->getBlockID()] = true;

    size_t iterations = 0;
    const size_t iteration_limit = std::max<size_t>(1024, block_count * block_count * 8);
    while (!worklist.empty()) {
      if (++iterations > iteration_limit) {
        write_diagnostic(context_, tu_id_, "warning", "alias_analysis_iteration_limit",
                         "flow-sensitive alias analysis exceeded its iteration limit", std::nullopt);
        return false;
      }

      const CFGBlock *block = worklist.front();
      worklist.pop_front();
      const size_t block_id = block->getBlockID();
      queued[block_id] = false;

      std::vector<const AliasState *> predecessor_states;
      for (auto it = block->pred_begin(); it != block->pred_end(); ++it) {
        const CFGBlock *predecessor = it->getReachableBlock();
        if (predecessor && reachable[predecessor->getBlockID()]) {
          predecessor_states.push_back(&block_outputs[predecessor->getBlockID()]);
        }
      }
      if (block != entry && predecessor_states.empty()) continue;

      AliasState input = block == entry ? seed : AliasState::join(predecessor_states);
      AliasState output = input;
      transfer_aliases_for_block(function_id, block, output);
      bool changed = !reachable[block_id] || !block_inputs[block_id].same_as(input) ||
                     !block_outputs[block_id].same_as(output);
      if (!changed) continue;

      reachable[block_id] = true;
      block_inputs[block_id] = std::move(input);
      block_outputs[block_id] = std::move(output);
      for (auto it = block->succ_begin(); it != block->succ_end(); ++it) {
        const CFGBlock *successor = it->getReachableBlock();
        if (!successor) continue;
        const size_t successor_id = successor->getBlockID();
        if (!queued[successor_id]) {
          worklist.push_back(successor);
          queued[successor_id] = true;
        }
      }
    }
    return true;
  }

  std::optional<std::pair<ElementContext, RangeInfo>> describe_stmt_element(
      const std::string &function_id,
      const std::string &block_id,
      const std::string &role,
      size_t index,
      const Stmt *stmt) {
    auto range = range_for_stmt(stmt, ast_.getSourceManager(), ast_.getLangOpts(), context_);
    if (!range) return std::nullopt;
    std::string element_id = stable_id(
        "cfg_element", {function_id, block_id, role, std::to_string(index), stmt->getStmtClassName(), range_key(*range)});
    return std::make_pair(ElementContext{tu_id_, function_id, block_id, element_id}, *range);
  }

  const CallExpr *direct_summary_call(const Stmt *stmt) const {
    if (!stmt) return nullptr;
    if (const auto *call = llvm::dyn_cast<CallExpr>(stmt)) return call;
    const Expr *value = nullptr;
    if (const auto *decl_stmt = llvm::dyn_cast<DeclStmt>(stmt)) {
      if (decl_stmt->isSingleDecl()) {
        if (const auto *var = llvm::dyn_cast<VarDecl>(decl_stmt->getSingleDecl())) {
          value = var->getInit();
        }
      }
    } else if (const auto *binary = llvm::dyn_cast<BinaryOperator>(stmt)) {
      if (binary->isAssignmentOp()) value = binary->getRHS();
    } else if (const auto *ret = llvm::dyn_cast<ReturnStmt>(stmt)) {
      value = ret->getRetValue();
    }
    value = value ? value->IgnoreParenCasts() : nullptr;
    return llvm::dyn_cast_or_null<CallExpr>(value);
  }

  std::vector<FlowSource> solved_summary_effect_targets(
      const CallExpr *call,
      const std::string &effect_location,
      const AliasState &aliases) const {
    std::vector<FlowSource> targets;
    if (effect_location.rfind("param_pointee:", 0) == 0) {
      std::string suffix = effect_location.substr(std::string("param_pointee:").size());
      char *end = nullptr;
      unsigned long parsed = std::strtoul(suffix.c_str(), &end, 10);
      if (!end || *end != '\0' || parsed >= call->getNumArgs()) return targets;
      const Expr *argument = call->getArg(static_cast<unsigned>(parsed));
      const FunctionDecl *callee = call->getDirectCallee();
      if (!callee || parsed >= callee->getNumParams()) return targets;
      QualType parameter_type = callee->getParamDecl(static_cast<unsigned>(parsed))->getType();
      if (parameter_type->isPointerType()) {
        AliasValue resolved = resolve_pointer_value(argument, aliases, ast_);
        for (const auto &target : resolved.targets) {
          if (target.location_key.empty()) continue;
          targets.push_back(FlowSource{argument, display_decl_for_alias(target, argument),
                                       llvm::isa_and_nonnull<FieldDecl>(target.decl),
                                       "interprocedural_summary", target.location_key});
        }
      } else if (parameter_type->isReferenceType()) {
        targets = resolve_flow_lvalue_targets(argument, "interprocedural_summary", aliases);
        for (auto &target : targets) target.confidence = "interprocedural_summary";
      }
    } else if (effect_location.rfind("global:", 0) == 0) {
      targets.push_back(FlowSource{call, nullptr, false, "interprocedural_summary", effect_location});
    }
    return targets;
  }

  void add_solved_summary_effects(const Stmt *stmt,
                                  const ElementContext &element,
                                  const RangeInfo &range,
                                  const AliasState &aliases,
                                  DefUseEffects &effects) const {
    if (context_.summaries_by_usr.empty()) return;
    const auto *call = llvm::dyn_cast_or_null<CallExpr>(stmt);
    if (!call) return;
    std::string callee_usr = usr_for_decl(call->getDirectCallee());
    auto found = context_.summaries_by_usr.find(callee_usr);
    if (found == context_.summaries_by_usr.end() || found->second.unknown) return;
    const SolvedSummary &summary = found->second;
    for (const auto &effect : summary.write_effects) {
      for (const auto &target : solved_summary_effect_targets(call, effect.location, aliases)) {
        std::string occurrence_id = stable_id(
            "summary_write_occurrence",
            {std::to_string(element.tu_id), element.element_id, summary.summary_id, target.location_key});
        DefUseAccess access{target.location_key, occurrence_id, target.decl, target.expr, range, "write", false};
        add_unique_definition(effects, DefUseDefinition{std::move(access), false});
      }
    }
  }

  void emit_solved_summary_dependency_edges(const Stmt *stmt,
                                             const ElementContext &element,
                                             const RangeInfo &range,
                                             const AliasState &aliases) {
    if (context_.summaries_by_usr.empty()) return;
    const auto *call = llvm::dyn_cast_or_null<CallExpr>(stmt);
    if (!call) return;
    std::string callee_usr = usr_for_decl(call->getDirectCallee());
    auto found = context_.summaries_by_usr.find(callee_usr);
    if (found == context_.summaries_by_usr.end() || found->second.unknown) return;
    const SolvedSummary &summary = found->second;
    for (const auto &effect : summary.write_effects) {
      std::vector<FlowSource> targets = solved_summary_effect_targets(call, effect.location, aliases);
      for (const auto &dependency : effect.dependencies) {
        if (dependency.rfind("param:", 0) != 0) continue;
        std::string suffix = dependency.substr(std::string("param:").size());
        char *end = nullptr;
        unsigned long parsed = std::strtoul(suffix.c_str(), &end, 10);
        if (!end || *end != '\0' || parsed >= call->getNumArgs()) continue;
        ResolvedFlowSources sources = resolve_flow_sources(call->getArg(static_cast<unsigned>(parsed)), aliases);
        for (const auto &source : sources.sources) {
          auto source_range = range_for_stmt(source.expr, ast_.getSourceManager(), ast_.getLangOpts(), context_);
          if (!source_range) continue;
          std::string source_id = emit_occurrence(context_, element.tu_id, "read", source.decl,
                                                  source.expr, *source_range, element,
                                                  "interprocedural_summary");
          for (const auto &target : targets) {
            std::string target_id = stable_id(
                "summary_write_occurrence",
                {std::to_string(element.tu_id), element.element_id, summary.summary_id, target.location_key});
            std::string call_id = stable_id(
                "occurrence",
                {std::to_string(element.tu_id), "call", "__call", range_key(range), element.element_id});
            emit_flow_edge(context_, element.tu_id, "def_use", source_id, target_id, range, element,
                           "interprocedural_summary", call_id, summary.summary_id);
          }
        }
      }
    }
  }

  std::unordered_set<std::string> summary_dependencies_for_location(
      const std::string &location,
      const ValueDecl *decl,
      const SummaryState &state,
      const std::unordered_map<const ValueDecl *, size_t> &parameter_indices) const {
    std::unordered_set<std::string> dependencies;
    bool found = false;
    auto add_location = [&](const std::string &candidate) {
      if (const auto *incoming = state.lookup(candidate)) {
        found = true;
        add_dependencies(dependencies, *incoming);
      }
    };
    auto wildcard = array_wildcard_location(location);
    if (wildcard && is_unknown_index_location(location)) {
      if (auto aggregate = array_aggregate_location(location)) add_location(*aggregate);
    } else {
      add_location(location);
      if (wildcard) add_location(*wildcard);
    }
    if (found) return dependencies;

    auto parameter = parameter_indices.find(decl);
    if (parameter != parameter_indices.end()) {
      dependencies.insert("param:" + std::to_string(parameter->second));
    } else if (location.rfind("global:", 0) == 0) {
      dependencies.insert("global:" + location.substr(std::string("global:").size()));
    } else if (location.rfind("heap:", 0) != 0) {
      dependencies.insert("unknown");
    }
    return dependencies;
  }

  std::unordered_set<std::string> summary_dependencies_for_sources(
      const Expr *expr,
      const AliasState &aliases,
      const SummaryState &state,
      const std::unordered_map<const ValueDecl *, size_t> &parameter_indices) const {
    std::unordered_set<std::string> dependencies;
    ResolvedFlowSources resolved = resolve_flow_sources(expr, aliases);
    for (const auto &source : resolved.sources) {
      auto location = location_key_for_source(source);
      if (!location) {
        dependencies.insert("unknown");
        continue;
      }
      add_dependencies(dependencies,
                       summary_dependencies_for_location(*location, source.decl, state, parameter_indices));
    }
    if (resolved.may_be_unknown) dependencies.insert("unknown");
    return dependencies;
  }

  void transfer_summary_for_stmt(
      const std::string &function_id,
      const std::string &block_id,
      const std::string &role,
      size_t index,
      const Stmt *stmt,
      AliasState &aliases,
      SummaryState &state,
      const std::unordered_map<const ValueDecl *, size_t> &parameter_indices,
      SummaryCollector *collector) {
    auto described = describe_stmt_element(function_id, block_id, role, index, stmt);
    if (!described) {
      transfer_aliases_for_stmt(stmt, aliases, ast_, &context_, tu_id_, function_id);
      return;
    }
    const auto &[element, range] = *described;
    DefUseEffects effects = collect_def_use_effects(context_, ast_, element, stmt, aliases);
    std::unordered_set<std::string> dependencies;
    std::string summary_call_id;
    const CallExpr *call = direct_summary_call(stmt);
    if (call) {
      ResolvedCallTargets targets = resolve_call_targets(call, aliases, ast_);
      const FunctionDecl *callee = targets.declarations.empty() ? nullptr : targets.declarations.front();
      auto call_range = range_for_stmt(call, ast_.getSourceManager(), ast_.getLangOpts(), context_);
      std::string call_id = stable_id(
          "call", {std::to_string(tu_id_), function_id,
                   call_range ? range_key(*call_range) : range_key(range)});
      summary_call_id = call_id;
      const auto *member_call = llvm::dyn_cast<CXXMemberCallExpr>(call);
      bool virtual_dispatch = targets.dispatch_kind == "virtual";
      SummaryCallConstraint constraint;
      constraint.call_id = call_id;
      constraint.candidate_callee_usrs = targets.usrs;
      constraint.dispatch_kind = targets.dispatch_kind;
      constraint.target_set_complete = targets.complete;
      constraint.resolution_reasons = targets.reasons;
      constraint.unresolved = !constraint.target_set_complete;
      if (targets.complete && targets.usrs.size() == 1) {
        constraint.callee_usr = targets.usrs.front();
      }
      for (unsigned i = 0; i < call->getNumArgs(); ++i) {
        const Expr *argument = call->getArg(i);
        constraint.argument_dependencies.push_back(
            summary_dependencies_for_sources(argument, aliases, state, parameter_indices));
        std::unordered_set<std::string> locations;
        if (callee && i < callee->getNumParams()) {
          QualType parameter_type = callee->getParamDecl(i)->getType();
          if (parameter_type->isPointerType()) {
            AliasValue resolved = resolve_pointer_value(argument, aliases, ast_);
            for (const auto &target : resolved.targets) {
              if (!target.location_key.empty()) locations.insert(target.location_key);
            }
            if (resolved.may_be_unknown) locations.insert("unknown");
          } else if (parameter_type->isReferenceType()) {
            std::vector<FlowSource> resolved =
                resolve_flow_lvalue_targets(argument, "syntactic_intra_procedural", aliases);
            for (const auto &target : resolved) locations.insert(target.location_key);
            if (flow_lvalue_may_be_unknown(argument, aliases)) locations.insert("unknown");
          }
        }
        constraint.argument_locations.push_back(std::move(locations));
      }
      if (member_call) {
        if (const Expr *receiver = member_call->getImplicitObjectArgument()) {
          constraint.receiver_dependencies =
              summary_dependencies_for_sources(receiver, aliases, state, parameter_indices);
          for (const auto &target :
               resolve_flow_lvalue_targets(receiver, "syntactic_intra_procedural", aliases)) {
            if (!target.location_key.empty()) constraint.receiver_locations.insert(target.location_key);
          }
          if (flow_lvalue_may_be_unknown(receiver, aliases)) {
            constraint.receiver_locations.insert("unknown");
          }
        }
      }
      if (collector) {
        auto [found, inserted] = collector->calls.emplace(call_id, constraint);
        if (!inserted) {
          found->second.unresolved = found->second.unresolved || constraint.unresolved;
          found->second.target_set_complete =
              found->second.target_set_complete && constraint.target_set_complete;
          for (const auto &candidate : constraint.candidate_callee_usrs) {
            if (std::find(found->second.candidate_callee_usrs.begin(),
                          found->second.candidate_callee_usrs.end(), candidate) ==
                found->second.candidate_callee_usrs.end()) {
              found->second.candidate_callee_usrs.push_back(candidate);
            }
          }
          for (const auto &reason : constraint.resolution_reasons) {
            if (std::find(found->second.resolution_reasons.begin(),
                          found->second.resolution_reasons.end(), reason) ==
                found->second.resolution_reasons.end()) {
              found->second.resolution_reasons.push_back(reason);
            }
          }
          add_dependencies(found->second.receiver_dependencies, constraint.receiver_dependencies);
          add_dependencies(found->second.receiver_locations, constraint.receiver_locations);
          if (found->second.argument_dependencies.size() < constraint.argument_dependencies.size()) {
            found->second.argument_dependencies.resize(constraint.argument_dependencies.size());
          }
          if (found->second.argument_locations.size() < constraint.argument_locations.size()) {
            found->second.argument_locations.resize(constraint.argument_locations.size());
          }
          for (size_t i = 0; i < constraint.argument_dependencies.size(); ++i) {
            add_dependencies(found->second.argument_dependencies[i], constraint.argument_dependencies[i]);
            add_dependencies(found->second.argument_locations[i], constraint.argument_locations[i]);
          }
        }
      }
      dependencies.insert(targets.usrs.empty() ? "unknown" : "call_return:" + call_id);
      if (virtual_dispatch) add_dependencies(dependencies, constraint.receiver_dependencies);
    } else {
      for (const auto &use : effects.uses) {
        add_dependencies(dependencies,
                         summary_dependencies_for_location(use.location_key, use.decl, state, parameter_indices));
      }
      if (effects.may_be_unknown) dependencies.insert("unknown");
    }

    if (const auto *ret = llvm::dyn_cast<ReturnStmt>(stmt); ret && collector) {
      add_dependencies(collector->return_dependencies, dependencies);
      const Expr *value = ret->getRetValue();
      if (value && value->getType()->isPointerType()) {
        if (!summary_call_id.empty()) {
          collector->return_points_to.insert("call_points_to:" + summary_call_id);
        } else if (value->isNullPointerConstant(ast_, Expr::NPC_ValueDependentIsNotNull)) {
          collector->return_points_to.insert("null");
        } else {
          AliasValue points_to = resolve_pointer_value(value, aliases, ast_);
          collector->return_points_to_unknown |= points_to.may_be_unknown;
          for (const auto &target : points_to.targets) {
            if (target.location_key.rfind("param_pointee:", 0) == 0 ||
                target.location_key.rfind("global:", 0) == 0 ||
                target.location_key.rfind("heap:", 0) == 0) {
              collector->return_points_to.insert(target.location_key);
            } else {
              collector->return_points_to_unknown = true;
            }
          }
        }
      }
    }
    for (const auto &definition : effects.definitions) {
      state.apply(definition, dependencies);
      if (collector && (definition.access.location_key.rfind("param_pointee:", 0) == 0 ||
                        definition.access.location_key.rfind("global:", 0) == 0)) {
        add_dependencies(collector->write_dependencies[definition.access.location_key], dependencies);
      }
    }
    transfer_aliases_for_stmt(stmt, aliases, ast_, &context_, tu_id_, function_id);
  }

  void transfer_summary_for_block(
      const std::string &function_id,
      const CFGBlock *block,
      const AliasState &input_aliases,
      SummaryState &state,
      const std::unordered_map<const ValueDecl *, size_t> &parameter_indices,
      SummaryCollector *collector) {
    std::string block_id = function_id + ":cfg:" + std::to_string(block->getBlockID());
    AliasState aliases = input_aliases;
    size_t index = 0;
    std::unordered_set<const Stmt *> statements;
    for (const CFGElement &element : *block) {
      if (auto cfg_stmt = element.getAs<CFGStmt>()) {
        const Stmt *stmt = cfg_stmt->getStmt();
        transfer_summary_for_stmt(function_id, block_id, "stmt", index++, stmt, aliases, state,
                                  parameter_indices, collector);
        statements.insert(stmt);
      }
    }
    if (const Stmt *terminator = block->getTerminatorStmt()) {
      if (statements.insert(terminator).second) {
        transfer_summary_for_stmt(function_id, block_id, "terminator", index++, terminator,
                                  aliases, state, parameter_indices, collector);
      }
    }
    if (const Stmt *condition = block->getTerminatorCondition()) {
      if (statements.insert(condition).second) {
        transfer_summary_for_stmt(function_id, block_id, "condition", index++, condition,
                                  aliases, state, parameter_indices, collector);
      }
    }
  }

  bool compute_and_emit_summary(FunctionDecl *decl,
                                const std::string &function_id,
                                const std::string &usr,
                                const RangeInfo &function_range,
                                const CFG &cfg,
                                const std::vector<AliasState> &alias_inputs) {
    std::unordered_map<const ValueDecl *, size_t> parameter_indices;
    SummaryState seed;
    for (unsigned i = 0; i < decl->getNumParams(); ++i) {
      const ParmVarDecl *parameter = decl->getParamDecl(i);
      parameter_indices.emplace(parameter, i);
      std::string key = decl_key(parameter);
      if (!key.empty()) seed.dependencies["decl:" + key].insert("param:" + std::to_string(i));
    }

    const size_t block_count = cfg.getNumBlockIDs();
    std::vector<SummaryState> block_inputs(block_count);
    std::vector<SummaryState> block_outputs(block_count);
    std::vector<bool> reachable(block_count, false);
    std::vector<bool> queued(block_count, false);
    std::deque<const CFGBlock *> worklist;
    const CFGBlock *entry = &cfg.getEntry();
    worklist.push_back(entry);
    queued[entry->getBlockID()] = true;
    size_t iterations = 0;
    const size_t iteration_limit = std::max<size_t>(1024, block_count * block_count * 16);
    while (!worklist.empty()) {
      if (++iterations > iteration_limit) {
        write_diagnostic(context_, tu_id_, "warning", "function_summary_iteration_limit",
                         "function summary analysis exceeded its iteration limit", function_range);
        return false;
      }
      const CFGBlock *block = worklist.front();
      worklist.pop_front();
      size_t block_id = block->getBlockID();
      queued[block_id] = false;
      std::vector<const SummaryState *> predecessors;
      for (auto it = block->pred_begin(); it != block->pred_end(); ++it) {
        const CFGBlock *predecessor = it->getReachableBlock();
        if (predecessor && reachable[predecessor->getBlockID()]) {
          predecessors.push_back(&block_outputs[predecessor->getBlockID()]);
        }
      }
      if (block != entry && predecessors.empty()) continue;
      SummaryState input = block == entry ? seed : SummaryState::join(predecessors);
      SummaryState output = input;
      transfer_summary_for_block(function_id, block, alias_inputs[block_id], output,
                                 parameter_indices, nullptr);
      bool changed = !reachable[block_id] || !block_inputs[block_id].same_as(input) ||
                     !block_outputs[block_id].same_as(output);
      if (!changed) continue;
      reachable[block_id] = true;
      block_inputs[block_id] = std::move(input);
      block_outputs[block_id] = std::move(output);
      for (auto it = block->succ_begin(); it != block->succ_end(); ++it) {
        const CFGBlock *successor = it->getReachableBlock();
        if (successor && !queued[successor->getBlockID()]) {
          worklist.push_back(successor);
          queued[successor->getBlockID()] = true;
        }
      }
    }

    SummaryCollector collector;
    for (const CFGBlock *block : cfg) {
      size_t block_id = block->getBlockID();
      if (!reachable[block_id]) continue;
      SummaryState state = block_inputs[block_id];
      transfer_summary_for_block(function_id, block, alias_inputs[block_id], state,
                                 parameter_indices, &collector);
    }

    std::string summary_id = stable_id(
        "function_summary", {usr, decl->getQualifiedNameAsString(), function_range.path, range_key(function_range)});
    std::string constraint_id = stable_id("function_summary_constraint", {std::to_string(tu_id_), summary_id});
    auto &out = *context_.outputs;
    if (!out.seen_function_summary_constraints.insert(constraint_id).second) return true;
    out.function_summary_constraints
        << "{\"constraint_id\":" << json_string(constraint_id)
        << ",\"summary_id\":" << json_string(summary_id)
        << ",\"function_id\":" << json_string(function_id)
        << ",\"function_usr\":" << (usr.empty() ? "null" : json_string(usr))
        << ",\"tu_id\":" << tu_id_
        << ",\"parameter_count\":" << decl->getNumParams()
        << ",\"return_dependencies\":";
    write_json_string_array(out.function_summary_constraints, collector.return_dependencies);
    out.function_summary_constraints << ",\"return_points_to\":";
    write_json_string_array(out.function_summary_constraints, collector.return_points_to);
    out.function_summary_constraints
        << ",\"return_points_to_unknown\":"
        << (collector.return_points_to_unknown ? "true" : "false")
        << ",\"write_effects\":[";
    std::vector<std::string> write_locations;
    for (const auto &[location, _] : collector.write_dependencies) write_locations.push_back(location);
    std::sort(write_locations.begin(), write_locations.end());
    for (size_t i = 0; i < write_locations.size(); ++i) {
      if (i) out.function_summary_constraints << ",";
      const auto &location = write_locations[i];
      out.function_summary_constraints << "{\"location\":" << json_string(location)
                                       << ",\"dependencies\":";
      write_json_string_array(out.function_summary_constraints, collector.write_dependencies.at(location));
      out.function_summary_constraints << "}";
    }
    out.function_summary_constraints << "],\"calls\":[";
    std::vector<std::string> call_ids;
    for (const auto &[call_id, _] : collector.calls) call_ids.push_back(call_id);
    std::sort(call_ids.begin(), call_ids.end());
    for (size_t i = 0; i < call_ids.size(); ++i) {
      if (i) out.function_summary_constraints << ",";
      const auto &call = collector.calls.at(call_ids[i]);
      out.function_summary_constraints
          << "{\"call_id\":" << json_string(call.call_id)
          << ",\"callee_usr\":" << (call.callee_usr.empty() ? "null" : json_string(call.callee_usr))
          << ",\"candidate_callee_usrs\":[";
      for (size_t candidate = 0; candidate < call.candidate_callee_usrs.size(); ++candidate) {
        if (candidate) out.function_summary_constraints << ",";
        out.function_summary_constraints << json_string(call.candidate_callee_usrs[candidate]);
      }
      out.function_summary_constraints
          << "],\"dispatch_kind\":" << json_string(call.dispatch_kind)
          << ",\"target_set_complete\":" << (call.target_set_complete ? "true" : "false")
          << ",\"resolution_reasons\":[";
      for (size_t reason = 0; reason < call.resolution_reasons.size(); ++reason) {
        if (reason) out.function_summary_constraints << ",";
        out.function_summary_constraints << json_string(call.resolution_reasons[reason]);
      }
      out.function_summary_constraints
          << "],\"unresolved\":" << (call.unresolved ? "true" : "false")
          << ",\"argument_dependencies\":[";
      for (size_t argument = 0; argument < call.argument_dependencies.size(); ++argument) {
        if (argument) out.function_summary_constraints << ",";
        write_json_string_array(out.function_summary_constraints, call.argument_dependencies[argument]);
      }
      out.function_summary_constraints << "],\"argument_locations\":[";
      for (size_t argument = 0; argument < call.argument_locations.size(); ++argument) {
        if (argument) out.function_summary_constraints << ",";
        write_json_string_array(out.function_summary_constraints, call.argument_locations[argument]);
      }
      out.function_summary_constraints << "],\"receiver_dependencies\":";
      write_json_string_array(out.function_summary_constraints, call.receiver_dependencies);
      out.function_summary_constraints << ",\"receiver_locations\":";
      write_json_string_array(out.function_summary_constraints, call.receiver_locations);
      out.function_summary_constraints << "}";
    }
    bool unknown = collector.return_dependencies.find("unknown") != collector.return_dependencies.end();
    for (const auto &[_, dependencies] : collector.write_dependencies) {
      unknown = unknown || dependencies.find("unknown") != dependencies.end();
    }
    for (const auto &[_, call] : collector.calls) unknown = unknown || call.unresolved;
    out.function_summary_constraints
        << "],\"unknown\":" << (unknown ? "true" : "false")
        << ",\"path\":" << json_string(function_range.path)
        << ",\"relative_path\":" << json_opt(function_range.relative_path)
        << ",\"range\":" << json_range(function_range)
        << ",\"confidence\":\"cfg_symbolic_summary\""
        << ",\"collector\":" << json_string(kCollector)
        << ",\"collection_status\":\"collected\"}\n";
    out.counts.function_summary_constraints += 1;
    return true;
  }

  void transfer_definitions_for_stmt(const std::string &function_id,
                                     const std::string &block_id,
                                     const std::string &role,
                                     size_t index,
                                     const Stmt *stmt,
                                     AliasState &aliases,
                                     DefState &definitions) {
    if (auto described = describe_stmt_element(function_id, block_id, role, index, stmt)) {
      const auto &[element, range] = *described;
      (void)range;
      DefUseEffects effects = collect_def_use_effects(context_, ast_, element, stmt, aliases);
      add_solved_summary_effects(stmt, element, range, aliases, effects);
      apply_definitions(effects, definitions);
    }
    transfer_aliases_for_stmt(stmt, aliases, ast_, &context_, tu_id_, function_id);
  }

  void transfer_definitions_for_block(const std::string &function_id,
                                      const CFGBlock *block,
                                      const AliasState &input_aliases,
                                      DefState &definitions) {
    std::string block_id = function_id + ":cfg:" + std::to_string(block->getBlockID());
    AliasState aliases = input_aliases;
    size_t index = 0;
    std::unordered_set<const Stmt *> statements;
    for (const CFGElement &element : *block) {
      if (auto cfg_stmt = element.getAs<CFGStmt>()) {
        const Stmt *stmt = cfg_stmt->getStmt();
        transfer_definitions_for_stmt(function_id, block_id, "stmt", index++, stmt, aliases, definitions);
        statements.insert(stmt);
      }
    }
    if (const Stmt *terminator = block->getTerminatorStmt()) {
      if (statements.insert(terminator).second) {
        transfer_definitions_for_stmt(function_id, block_id, "terminator", index++, terminator, aliases, definitions);
      }
    }
    if (const Stmt *condition = block->getTerminatorCondition()) {
      if (statements.insert(condition).second) {
        transfer_definitions_for_stmt(function_id, block_id, "condition", index++, condition, aliases, definitions);
      }
    }
  }

  bool compute_definition_states(const std::string &function_id,
                                 const CFG &cfg,
                                 const std::vector<AliasState> &alias_inputs,
                                 std::vector<DefState> &block_inputs) {
    const size_t block_count = cfg.getNumBlockIDs();
    block_inputs.assign(block_count, DefState{});
    std::vector<DefState> block_outputs(block_count);
    std::vector<bool> reachable(block_count, false);
    std::vector<bool> queued(block_count, false);
    std::deque<const CFGBlock *> worklist;
    const CFGBlock *entry = &cfg.getEntry();
    worklist.push_back(entry);
    queued[entry->getBlockID()] = true;

    size_t iterations = 0;
    const size_t iteration_limit = std::max<size_t>(1024, block_count * block_count * 16);
    while (!worklist.empty()) {
      if (++iterations > iteration_limit) {
        write_diagnostic(context_, tu_id_, "warning", "def_use_analysis_iteration_limit",
                         "reaching-definitions analysis exceeded its iteration limit", std::nullopt);
        return false;
      }
      const CFGBlock *block = worklist.front();
      worklist.pop_front();
      const size_t block_id = block->getBlockID();
      queued[block_id] = false;

      std::vector<const DefState *> predecessor_states;
      for (auto it = block->pred_begin(); it != block->pred_end(); ++it) {
        const CFGBlock *predecessor = it->getReachableBlock();
        if (predecessor && reachable[predecessor->getBlockID()]) {
          predecessor_states.push_back(&block_outputs[predecessor->getBlockID()]);
        }
      }
      if (block != entry && predecessor_states.empty()) continue;

      DefState input = DefState::join(predecessor_states);
      DefState output = input;
      transfer_definitions_for_block(function_id, block, alias_inputs[block_id], output);
      bool changed = !reachable[block_id] || !block_inputs[block_id].same_as(input) ||
                     !block_outputs[block_id].same_as(output);
      if (!changed) continue;

      reachable[block_id] = true;
      block_inputs[block_id] = std::move(input);
      block_outputs[block_id] = std::move(output);
      for (auto it = block->succ_begin(); it != block->succ_end(); ++it) {
        const CFGBlock *successor = it->getReachableBlock();
        if (!successor) continue;
        const size_t successor_id = successor->getBlockID();
        if (!queued[successor_id]) {
          worklist.push_back(successor);
          queued[successor_id] = true;
        }
      }
    }
    return true;
  }

  void transfer_aliases_for_block(const std::string &function_id,
                                  const CFGBlock *block,
                                  AliasState &state) {
    std::unordered_set<const Stmt *> statements;
    for (const CFGElement &element : *block) {
      if (auto cfg_stmt = element.getAs<CFGStmt>()) {
        const Stmt *stmt = cfg_stmt->getStmt();
        transfer_aliases_for_stmt(stmt, state, ast_, &context_, tu_id_, function_id);
        statements.insert(stmt);
      }
    }
    if (const Stmt *terminator = block->getTerminatorStmt()) {
      if (statements.insert(terminator).second) {
        transfer_aliases_for_stmt(terminator, state, ast_, &context_, tu_id_, function_id);
      }
    }
    if (const Stmt *condition = block->getTerminatorCondition()) {
      if (statements.insert(condition).second) {
        transfer_aliases_for_stmt(condition, state, ast_, &context_, tu_id_, function_id);
      }
    }
  }

  void emit_block_and_elements(const std::string &function_id,
                               const CFGBlock *block,
                               const RangeInfo &function_range,
                               const AliasState &input_aliases,
                               const DefState &input_definitions) {
    std::string block_id = function_id + ":cfg:" + std::to_string(block->getBlockID());
    std::string label = "body";
    if (block->empty() && block->succ_empty()) label = "exit";
    if (block->pred_empty() && !block->succ_empty()) label = "entry";
    auto &out = *context_.outputs;
    if (out.seen_blocks.insert(block_id).second) {
      out.cfg_blocks << "{\"block_id\":" << json_string(block_id)
                     << ",\"function_id\":" << json_string(function_id)
                     << ",\"tu_id\":" << tu_id_
                     << ",\"label\":" << json_string(label)
                     << ",\"path\":" << json_string(function_range.path)
                     << ",\"relative_path\":" << json_opt(function_range.relative_path)
                     << ",\"range\":" << json_range(function_range)
                     << ",\"synthetic\":false"
                     << ",\"collector\":" << json_string(kCollector)
                     << ",\"collection_status\":\"collected\"}\n";
      out.counts.cfg_blocks += 1;
    }

    AliasState aliases = input_aliases;
    DefState definitions = input_definitions;
    size_t index = 0;
    std::unordered_set<const Stmt *> emitted_statements;
    std::unordered_set<std::string> emitted_def_use_sites;
    for (const CFGElement &element : *block) {
      if (auto cfg_stmt = element.getAs<CFGStmt>()) {
        const Stmt *stmt = cfg_stmt->getStmt();
        emit_stmt_element(function_id, block_id, "stmt", index++, stmt, aliases, definitions,
                          emitted_def_use_sites);
        transfer_aliases_for_stmt(stmt, aliases, ast_, &context_, tu_id_, function_id);
        emitted_statements.insert(stmt);
      }
    }
    if (const Stmt *terminator = block->getTerminatorStmt()) {
      if (emitted_statements.insert(terminator).second) {
        emit_stmt_element(function_id, block_id, "terminator", index++, terminator, aliases, definitions,
                          emitted_def_use_sites);
        transfer_aliases_for_stmt(terminator, aliases, ast_, &context_, tu_id_, function_id);
      }
    }
    if (const Stmt *condition = block->getTerminatorCondition()) {
      if (emitted_statements.insert(condition).second) {
        emit_stmt_element(function_id, block_id, "condition", index++, condition, aliases, definitions,
                          emitted_def_use_sites);
        transfer_aliases_for_stmt(condition, aliases, ast_, &context_, tu_id_, function_id);
      }
    }
  }

  void emit_stmt_element(const std::string &function_id,
                         const std::string &block_id,
                         const std::string &role,
                         size_t index,
                         const Stmt *stmt,
                         const AliasState &aliases,
                         DefState &definitions,
                         std::unordered_set<std::string> &emitted_def_use_sites) {
    auto described = describe_stmt_element(function_id, block_id, role, index, stmt);
    if (!described) return;
    const auto &[element_context, range] = *described;
    const std::string &element_id = element_context.element_id;
    auto &out = *context_.outputs;
    if (out.seen_elements.insert(element_id).second) {
      out.cfg_elements << "{\"element_id\":" << json_string(element_id)
                       << ",\"function_id\":" << json_string(function_id)
                       << ",\"block_id\":" << json_string(block_id)
                       << ",\"tu_id\":" << tu_id_
                       << ",\"statement_kind\":" << json_string(std::string(role) + ":" + stmt->getStmtClassName())
                       << ",\"path\":" << json_string(range.path)
                       << ",\"relative_path\":" << json_opt(range.relative_path)
                       << ",\"range\":" << json_range(range)
                       << ",\"collector\":" << json_string(kCollector)
                       << ",\"collection_status\":\"collected\"}\n";
      out.counts.cfg_elements += 1;
    }
    FlowExtractor(context_, ast_, element_context, range, aliases).process(stmt);
    DefUseEffects effects = collect_def_use_effects(context_, ast_, element_context, stmt, aliases);
    add_solved_summary_effects(stmt, element_context, range, aliases, effects);
    emit_solved_summary_dependency_edges(stmt, element_context, range, aliases);
    emit_def_use_edges(context_, effects, definitions, emitted_def_use_sites, range, element_context);
  }

  void emit_edges(const std::string &function_id,
                  const CFGBlock *block,
                  const RangeInfo &function_range) {
    std::string from_id = function_id + ":cfg:" + std::to_string(block->getBlockID());
    for (auto it = block->succ_begin(); it != block->succ_end(); ++it) {
      const CFGBlock *succ = it->getReachableBlock();
      if (!succ) {
        continue;
      }
      std::string to_id = function_id + ":cfg:" + std::to_string(succ->getBlockID());
      std::string edge_id = stable_id("cfg_edge", {function_id, from_id, to_id});
      auto &out = *context_.outputs;
      if (out.seen_cfg_edges.insert(edge_id).second) {
        out.cfg_edges << "{\"edge_id\":" << json_string(edge_id)
                      << ",\"function_id\":" << json_string(function_id)
                      << ",\"tu_id\":" << tu_id_
                      << ",\"from_block_id\":" << json_string(from_id)
                      << ",\"to_block_id\":" << json_string(to_id)
                      << ",\"kind\":\"successor\""
                      << ",\"synthetic\":false"
                      << ",\"collector\":" << json_string(kCollector)
                      << ",\"collection_status\":\"collected\"}\n";
        out.counts.cfg_edges += 1;
      }
    }
  }

  Context &context_;
  ASTContext &ast_;
  size_t tu_id_;
};

class FlowConsumer : public ASTConsumer {
 public:
  explicit FlowConsumer(Context &context) : context_(context) {}

  void HandleTranslationUnit(ASTContext &ast) override {
    SourceManager &sm = ast.getSourceManager();
    FileID main_file = sm.getMainFileID();
    std::string path = absolute_path(
        normalize_slashes(sm.getFilename(sm.getLocForStartOfFile(main_file)).str()));
    auto found = context_.tu_ids_by_path.find(path);
    size_t tu_id = found == context_.tu_ids_by_path.end()
                       ? context_.outputs->counts.parsed_translation_units
                       : found->second;
    context_.outputs->counts.parsed_translation_units += 1;
    FunctionVisitor visitor(context_, ast, tu_id);
    visitor.traverse_decl(ast.getTranslationUnitDecl());
  }

 private:
  Context &context_;
};

class FlowAction : public ASTFrontendAction {
 public:
  explicit FlowAction(Context &context) : context_(context) {}

  std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance &, llvm::StringRef) override {
    return std::make_unique<FlowConsumer>(context_);
  }

 private:
  Context &context_;
};

class FlowActionFactory : public FrontendActionFactory {
 public:
  explicit FlowActionFactory(Context &context) : context_(context) {}

  std::unique_ptr<FrontendAction> create() override {
    return std::make_unique<FlowAction>(context_);
  }

 private:
  Context &context_;
};

bool open_outputs(const std::string &out_dir, Outputs &outputs) {
  llvm::sys::fs::create_directories(out_dir);
  outputs.functions.open(out_dir + "/functions.jsonl");
  outputs.cfg_blocks.open(out_dir + "/cfg_blocks.jsonl");
  outputs.cfg_edges.open(out_dir + "/cfg_edges.jsonl");
  outputs.cfg_elements.open(out_dir + "/cfg_elements.jsonl");
  outputs.symbol_occurrences.open(out_dir + "/symbol_occurrences.jsonl");
  outputs.var_accesses.open(out_dir + "/var_accesses.jsonl");
  outputs.call_facts.open(out_dir + "/call_facts.jsonl");
  outputs.flow_edges.open(out_dir + "/flow_edges.jsonl");
  outputs.abstract_locations.open(out_dir + "/abstract_locations.jsonl");
  outputs.function_summary_constraints.open(out_dir + "/function_summary_constraints.jsonl");
  outputs.call_resolutions.open(out_dir + "/call_resolutions.jsonl");
  outputs.method_hierarchy.open(out_dir + "/method_hierarchy.jsonl");
  outputs.diagnostics.open(out_dir + "/diagnostics.jsonl");
  return outputs.functions && outputs.cfg_blocks && outputs.cfg_edges && outputs.cfg_elements &&
         outputs.symbol_occurrences && outputs.var_accesses && outputs.call_facts &&
         outputs.flow_edges && outputs.abstract_locations && outputs.function_summary_constraints &&
         outputs.call_resolutions && outputs.method_hierarchy && outputs.diagnostics;
}

std::string collector_version() {
  std::string version = std::string("clang tooling LLVM ") + LLVM_VERSION_STRING;
#ifdef LLVM_REVISION
  version += " (";
  version += LLVM_REVISION;
  version += ")";
#endif
  return version;
}

void write_manifest(const Context &context) {
  const Counts &c = context.outputs->counts;
  std::ofstream out(context.out + "/flow_manifest.json");
  out << "{\n"
      << "  \"schema_version\": 4,\n"
      << "  \"project_root\": " << json_string(context.project_root) << ",\n"
      << "  \"compile_db_path\": " << json_string(context.compdb) << ",\n"
      << "  \"out_dir\": " << json_string(context.out) << ",\n"
      << "  \"tool_path\": null,\n"
      << "  \"collector\": " << json_string(kCollector) << ",\n"
      << "  \"collector_version\": " << json_string(collector_version()) << ",\n"
      << "  \"analysis_world\": " << json_string(context.analysis_world) << ",\n"
      << "  \"translation_unit_count\": " << c.translation_units << ",\n"
      << "  \"parsed_translation_unit_count\": " << c.parsed_translation_units << ",\n"
      << "  \"failed_translation_unit_count\": " << c.failed_translation_units << ",\n"
      << "  \"function_count\": " << c.functions << ",\n"
      << "  \"cfg_block_count\": " << c.cfg_blocks << ",\n"
      << "  \"cfg_edge_count\": " << c.cfg_edges << ",\n"
      << "  \"cfg_element_count\": " << c.cfg_elements << ",\n"
      << "  \"symbol_occurrence_count\": " << c.symbol_occurrences << ",\n"
      << "  \"var_access_count\": " << c.var_accesses << ",\n"
      << "  \"call_fact_count\": " << c.call_facts << ",\n"
      << "  \"flow_edge_count\": " << c.flow_edges << ",\n"
      << "  \"def_use_edge_count\": " << c.def_use_edges << ",\n"
      << "  \"abstract_location_count\": " << c.abstract_locations << ",\n"
      << "  \"function_summary_constraint_count\": " << c.function_summary_constraints << ",\n"
      << "  \"function_summary_count\": 0,\n"
      << "  \"call_binding_count\": 0,\n"
      << "  \"call_resolution_count\": " << c.call_resolutions << ",\n"
      << "  \"method_hierarchy_count\": " << c.method_hierarchy << ",\n"
      << "  \"diagnostic_count\": " << c.diagnostics << ",\n"
      << "  \"outputs\": {\n"
      << "    \"manifest\": " << json_string(context.out + "/flow_manifest.json") << ",\n"
      << "    \"functions\": " << json_string(context.out + "/functions.jsonl") << ",\n"
      << "    \"cfg_blocks\": " << json_string(context.out + "/cfg_blocks.jsonl") << ",\n"
      << "    \"cfg_edges\": " << json_string(context.out + "/cfg_edges.jsonl") << ",\n"
      << "    \"cfg_elements\": " << json_string(context.out + "/cfg_elements.jsonl") << ",\n"
      << "    \"symbol_occurrences\": " << json_string(context.out + "/symbol_occurrences.jsonl") << ",\n"
      << "    \"var_accesses\": " << json_string(context.out + "/var_accesses.jsonl") << ",\n"
      << "    \"call_facts\": " << json_string(context.out + "/call_facts.jsonl") << ",\n"
      << "    \"flow_edges\": " << json_string(context.out + "/flow_edges.jsonl") << ",\n"
      << "    \"abstract_locations\": " << json_string(context.out + "/abstract_locations.jsonl") << ",\n"
      << "    \"function_summary_constraints\": " << json_string(context.out + "/function_summary_constraints.jsonl") << ",\n"
      << "    \"function_summaries\": " << json_string(context.out + "/function_summaries.jsonl") << ",\n"
      << "    \"fact_owners\": " << json_string(context.out + "/fact_owners.json") << ",\n"
      << "    \"call_bindings\": " << json_string(context.out + "/call_bindings.jsonl") << ",\n"
      << "    \"call_resolutions\": " << json_string(context.out + "/call_resolutions.jsonl") << ",\n"
      << "    \"method_hierarchy\": " << json_string(context.out + "/method_hierarchy.jsonl") << ",\n"
      << "    \"diagnostics\": " << json_string(context.out + "/diagnostics.jsonl") << "\n"
      << "  },\n"
      << "  \"limitations\": [\n"
      << "    \"cfg_blocks and cfg_edges come from clang::CFG::buildCFG, not synthetic scaffolding\",\n"
      << "    \"flow_edges use CFG flow-sensitive local pointer/reference may-alias states and remain intra-procedural\",\n"
      << "    \"branch and loop joins preserve multiple local alias targets; unresolved targets fall back to conservative_unknown\",\n"
      << "    \"dependent function templates are skipped in v1 to keep Clang CFG collection stable on large template-heavy projects\",\n"
      << "    \"constant and unknown array indices, function-local global effects, pointer field projections, and new/malloc allocation sites use structural abstract locations\",\n"
      << "    \"pointer arithmetic, placement new, realloc, unions, type-punning, escaped heap objects, and cross-function aliases remain conservative\",\n"
      << "    \"def_use edges include function-local may-reaching-definitions and loaded direct-call summary effects\",\n"
      << "    \"parameter and external global initial reads remain external roots rather than fabricated definitions\",\n"
      << "    \"indirect and virtual dispatch, unknown aliases, and path feasibility remain conservative\"\n"
      << "  ]\n"
      << "}\n";
}

}  // namespace

int main(int argc, const char **argv) {
  auto cli = parse_cli(argc, argv);
  if (!cli) {
    std::cerr << usage() << "\n";
    return 2;
  }

  Context context;
  context.project_root = absolute_path(cli->project_root);
  context.compdb = absolute_path(cli->compdb);
  context.compdb_dir = parent_path(context.compdb);
  context.out = absolute_path(cli->out);
  context.analysis_world = cli->analysis_world;
  context.summary_only = cli->summary_only;
  if (!cli->summary_db.empty()) {
    std::string summary_error;
    if (!load_summary_db(absolute_path(cli->summary_db), context.summaries_by_usr, summary_error)) {
      std::cerr << "failed to load summary database: " << summary_error << "\n";
      return 1;
    }
  }

  if (!cli->call_resolution_db.empty()) {
    std::string resolution_error;
    if (!load_call_resolution_db(absolute_path(cli->call_resolution_db),
                                 context.call_resolutions_by_id, resolution_error)) {
      std::cerr << "failed to load call resolution database: " << resolution_error << "\n";
      return 1;
    }
  }

  if (!cli->fact_owner_map.empty()) {
    std::string owner_error;
    if (!load_tu_identity_map(absolute_path(cli->fact_owner_map), context.fact_owner_by_path,
                              owner_error)) {
      std::cerr << "failed to load fact owner map: " << owner_error << "\n";
      return 1;
    }
  }

  std::string error;
  auto compilations = JSONCompilationDatabase::loadFromFile(
      context.compdb, error, JSONCommandLineSyntax::AutoDetect);
  if (!compilations) {
    std::cerr << "failed to load compile database: " << error << "\n";
    return 1;
  }

  std::vector<std::string> files = compilations->getAllFiles();
  std::vector<CompileCommand> commands = compilations->getAllCompileCommands();
  std::sort(files.begin(), files.end());
  if (cli->tu_identity_map.empty()) {
    for (size_t i = 0; i < commands.size(); ++i) {
      context.tu_ids_by_path.emplace(compile_command_source_path(commands[i]), i);
    }
  } else {
    std::string identity_error;
    if (!load_tu_identity_map(absolute_path(cli->tu_identity_map), context.tu_ids_by_path, identity_error)) {
      std::cerr << "failed to load TU identity map: " << identity_error << "\n";
      return 1;
    }
    for (const auto &command : commands) {
      std::string path = compile_command_source_path(command);
      if (context.tu_ids_by_path.find(path) == context.tu_ids_by_path.end()) {
        std::cerr << "TU identity map is missing " << path << "\n";
        return 1;
      }
    }
  }

  Outputs outputs;
  outputs.counts.translation_units = commands.size();
  if (!open_outputs(context.out, outputs)) {
    std::cerr << "failed to open output files under " << context.out << "\n";
    return 1;
  }
  context.outputs = &outputs;

  ClangTool tool(*compilations, files);
  FlowActionFactory factory(context);
  int result = tool.run(&factory);
  outputs.counts.failed_translation_units =
      outputs.counts.translation_units > outputs.counts.parsed_translation_units
          ? outputs.counts.translation_units - outputs.counts.parsed_translation_units
          : 0;
  if (result != 0 && outputs.counts.failed_translation_units == 0) {
    outputs.counts.failed_translation_units = 1;
    if (outputs.counts.parsed_translation_units > 0) {
      outputs.counts.parsed_translation_units -= 1;
    }
  }
  write_manifest(context);
  return result == 0 ? 0 : result;
}
