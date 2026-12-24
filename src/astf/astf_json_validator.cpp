/*
 Hanoh Haim
 Cisco Systems, Inc.
*/

/*
Copyright (c) 2015-2017 Cisco Systems, Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/
#include "astf_json_validator.h"
#include "inet_pton.h"

using std::cerr;
using std::endl;


bool CAstfJsonValidator::Create(std::string input_schema_file){
    m_input_schema_file = input_schema_file;
    if (!valijson::utils::loadDocument(m_input_schema_file, m_schema_doc)) {
        return(false);
    }

    m_schema_adapter = new JsonCppAdapter(m_schema_doc);
    if ( m_schema_adapter == nullptr ) {
        printf("Could not create instance of JsonCppAdapter\n");
        return false;
    }

    try {
        m_parser.populateSchema(*m_schema_adapter, m_schema);
    } catch(const std::exception &e) {
        delete m_schema_adapter;
        printf("Populate ASTF JSON schema failed. Error:\n%s\n", e.what());
        return false;
    }
    return(true);
}

bool CAstfJsonValidator::validate_ip_gen(const Json::Value &ip_gen, std::string &err) {

    std::string a[]={"ip_start","ip_end","ip_offset"};
    for (const std::string &key : a) {
        std::string s=ip_gen[key].asString();

        int rc;
        uint32_t ip_num;
        rc = my_inet_pton4(s.c_str(), (unsigned char *)&ip_num);
        if (!rc) {
            std::stringstream ss;
            ss << "Validation failed : Bad IP address " << s <<std::endl;
            err = ss.str();
            return(false);
        }
    }
    return true;
}


bool CAstfJsonValidator::validate_program(const Json::Value &profile, std::string &err) {
    const auto &programs = profile["program_list"];
    const auto &pools = profile["ip_gen_dist_list"];
    const auto &buffers = profile["buf_list"];
    const auto groups = profile["tg_names"].size();
    auto valid_index = [](const Json::Value &index, const Json::Value &list) {
        return index.isUInt() && index.asUInt() < list.size();
    };
    if (groups >= UINT16_MAX) {
        err = "Validation failed: too many template groups";
        return false;
    }
    bool has_rate = false;
    for (const auto &entry : profile["templates"]) {
        const auto &client = entry["client_template"];
        const auto &server = entry["server_template"];
        if (!valid_index(client["program_index"], programs) ||
            !valid_index(server["program_index"], programs)) {
            err = "Validation failed: invalid program index";
            return false;
        }
        const auto &c = client["ip_gen"]["dist_client"]["index"];
        const auto &s = client["ip_gen"]["dist_server"]["index"];
        if (!valid_index(c, pools) || !valid_index(s, pools) ||
            pools[c.asUInt()]["dir"] != "c" || pools[s.asUInt()]["dir"] != "s") {
            err = "Validation failed: invalid client or server IP pool";
            return false;
        }
        const auto &group = entry["tg_id"];
        if (!group.isNull() && (!group.isUInt() || group.asUInt() > groups)) {
            err = "Validation failed: invalid template group";
            return false;
        }
        if (server["assoc"].empty()) {
            err = "Validation failed: missing server association";
            return false;
        }
        // Templates called by another program may omit cps. The scheduler
        // still needs at least one template that starts connections.
        if (client["cps"].asDouble() > 0)
            has_rate = true;
    }
    if (!has_rate) {
        err = "Validation failed: at least one template must specify a positive cps";
        return false;
    }
    for (const auto &program : programs) {
        for (const auto &cmd : program["commands"]) {
            if (cmd.isMember("buf_index") && !valid_index(cmd["buf_index"], buffers)) {
                err = "Validation failed: invalid buffer index";
                return false;
            }
            if (cmd["name"] == "set_template" &&
                (!cmd["tg_id"].isUInt() || !cmd["tg_id"].asUInt() || cmd["tg_id"].asUInt() > groups)) {
                err = "Validation failed: invalid target template group";
                return false;
            }
        }
    }
    for (const auto &pool : pools) {
        if (!validate_ip_gen(pool, err))
            return false;
    }
    return true;
}


bool CAstfJsonValidator::validate_profile(const Json::Value &profile, std::string &err) {

    Validator validator;
    JsonCppAdapter myTargetAdapter(profile);

    ValidationResults results;
    if (!validator.validate(m_schema, myTargetAdapter, &results)) {
        std::stringstream ss;
        ss << "Validation failed." << std::endl;
        ValidationResults::Error error;
        unsigned int errorNum = 1;
        while (results.popError(error)) {
            ss << "Error #" << errorNum << std::endl;
            ss << "  ";
            for (const std::string &contextElement : error.context) {
                ss << contextElement << " ";
            }
            ss << std::endl;
            ss << "    - " << error.description << std::endl;
            ++errorNum;
        }
        err = ss.str();
        return(false);
    }
    return (validate_program(profile,err));
}

bool CAstfJsonValidator::validate_profile_file(std::string  input_json_filename, 
                                               std::string & err){
    Json::Value myTargetDoc;

    if (!valijson::utils::loadDocument(input_json_filename, myTargetDoc)) {
        std::stringstream ss;
        ss << "ERROR loading "<< input_json_filename<< "  \n";
        err = ss.str();
        return(false);
    }
    return (validate_profile(myTargetDoc, err));
}

void CAstfJsonValidator::Delete(){
    if (m_schema_adapter) {
        delete  m_schema_adapter;
        m_schema_adapter= NULL;
    }
}




