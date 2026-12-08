#pragma once
#include <string>
#include <vector>
#include <map>
#include <cctype>
#include <cstdlib>
struct Json {
 enum class Type { Null, Bool, Number, String, Array, Object } type=Type::Null;
 std::string value; std::vector<Json> array; std::map<std::string,Json> object;
 const Json& get(const std::string& k) const { static const Json empty; auto i=object.find(k); return i==object.end()?empty:i->second; }
 bool truth() const { return type==Type::Bool && value=="true"; }
 static std::string quote(const std::string& s) { std::string o="\""; const char* hex="0123456789abcdef"; for(unsigned char c:s) { if(c=='"'||c=='\\') { o+='\\'; o+=static_cast<char>(c); } else if(c<32) { o+="\\u00"; o+=hex[c>>4]; o+=hex[c&15]; } else o+=static_cast<char>(c); } return o+'"'; }
 static bool parse(const std::string& s, Json& out) { size_t p=0; if(!read(s,p,out,0)) return false; ws(s,p); return p==s.size(); }
private:
 static void ws(const std::string& s,size_t& p) { while(p<s.size() && (s[p]==' '||s[p]=='\n'||s[p]=='\r'||s[p]=='\t')) ++p; }
 static void utf8(std::string& o,unsigned n) { if(n<128) o+=static_cast<char>(n); else if(n<2048) { o+=static_cast<char>(0xc0|(n>>6)); o+=static_cast<char>(0x80|(n&63)); } else if(n<65536) { o+=static_cast<char>(0xe0|(n>>12)); o+=static_cast<char>(0x80|((n>>6)&63)); o+=static_cast<char>(0x80|(n&63)); } else { o+=static_cast<char>(0xf0|(n>>18)); o+=static_cast<char>(0x80|((n>>12)&63)); o+=static_cast<char>(0x80|((n>>6)&63)); o+=static_cast<char>(0x80|(n&63)); } }
 static bool hex4(const std::string& s,size_t& p,unsigned& n) { if(p+4>s.size()) return false; n=0; for(int i=0;i<4;++i) { char c=s[p++]; n<<=4; if(c>='0'&&c<='9') n+=c-'0'; else if(c>='a'&&c<='f') n+=c-'a'+10; else if(c>='A'&&c<='F') n+=c-'A'+10; else return false; } return true; }
 static bool str(const std::string& s,size_t& p,std::string& o) { if(p>=s.size()||s[p++]!='"') return false; while(p<s.size()) { unsigned char c=static_cast<unsigned char>(s[p++]); if(c=='"') return true; if(c<32) return false; if(c!='\\') { o+=static_cast<char>(c); continue; } if(p==s.size()) return false; char e=s[p++]; if(e=='"'||e=='\\'||e=='/') o+=e; else if(e=='b') o+='\b'; else if(e=='f') o+='\f'; else if(e=='n') o+='\n'; else if(e=='r') o+='\r'; else if(e=='t') o+='\t'; else if(e=='u') { unsigned n=0; if(!hex4(s,p,n)) return false; if(n>=0xd800&&n<=0xdbff) { if(p+2>s.size()||s[p++]!='\\'||s[p++]!='u') return false; unsigned l=0; if(!hex4(s,p,l)||l<0xdc00||l>0xdfff) return false; n=0x10000+((n-0xd800)<<10)+(l-0xdc00); } else if(n>=0xdc00&&n<=0xdfff) return false; utf8(o,n); } else return false; } return false; }
 static bool read(const std::string& s,size_t& p,Json& o,int depth) { if(depth>64) return false; ws(s,p); if(p==s.size()) return false; char c=s[p]; if(c=='"') { o.type=Type::String; return str(s,p,o.value); } if(c=='{'||c=='[') { ++p; o.type=c=='{'?Type::Object:Type::Array; ws(s,p); if(p<s.size()&&s[p]==(c=='{'?'}':']')) { ++p; return true; } for(;;) { std::string key; if(c=='{') { ws(s,p); if(!str(s,p,key)) return false; ws(s,p); if(p==s.size()||s[p++]!=':') return false; } Json v; if(!read(s,p,v,depth+1)) return false; if(c=='{') o.object[key]=v; else o.array.push_back(v); ws(s,p); if(p==s.size()) return false; char d=s[p++]; if(d==(c=='{'?'}':']')) return true; if(d!=',') return false; } } for(const char* lit:{"true","false","null"}) { size_t n=std::char_traits<char>::length(lit); if(s.compare(p,n,lit)==0) { p+=n; o.value=lit; o.type=o.value=="null"?Type::Null:Type::Bool; return true; } } size_t start=p; if(s[p]=='-') ++p; if(p==s.size()||!std::isdigit(static_cast<unsigned char>(s[p]))) return false; while(p<s.size() && (std::isdigit(static_cast<unsigned char>(s[p]))||s[p]=='.'||s[p]=='e'||s[p]=='E'||s[p]=='+'||s[p]=='-')) ++p; o.type=Type::Number; o.value=s.substr(start,p-start); return true; }
};
