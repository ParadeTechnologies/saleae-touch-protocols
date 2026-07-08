"""
HID-I2C Protocol v1 processor. For use with the Parade Technologies Touch Protocols
High Level Analyzer for the Saleae Logic2 software.
"""

from saleae.analyzers import AnalyzerFrame # type: ignore #pylint: disable=import-error

from pt_protocol import PtProtocol

class HID1 (PtProtocol):
    """
    HID-I2C Protocol Version 1 I2C packet parser.
    """
    # HID Register Addresses
    REGISTER_ADDRESS_HID_DESCRIPTOR = 0x0001
    REGISTER_ADDRESS_REPORT_DESCRIPTOR = 0x0002
    REGISTER_ADDRESS_OUTPUT = 0x0004
    REGISTER_ADDRESS_COMMAND = 0x0005

    # HID Input Report Constants
    IDX_INPUT_REPORT_MIN_LENGTH = 3
    IDX_INPUT_REPORT_PAYLOAD_START = 3
    IDX_INPUT_REPORT_LEN_LSB = 0
    IDX_INPUT_REPORT_LEN_MSB = 1
    IDX_INPUT_REPORT_ID = 2

    # HID Command Constants Common to Cmd and Out Formats
    LEN_REGISTER_ADDRESS_FIELD = 2
    IDX_REGISTER_ADDRESS_LSB = 0
    IDX_REGISTER_ADDRESS_MSB = 1

    # HID Command Register Constants
    LEN_CMD_REGISTER_MIN = 9
    IDX_CMD_REGISTER_REPORT_TYPE = 2
    IDX_CMD_REGISTER_REPORT_ID = 2
    IDX_CMD_REGISTER_REPORT_ID_ALT = 4
    IDX_CMD_REGISTER_OP_CODE = 3
    IDX_CMD_REGISTER_LENGTH_OF_REPORT_LSB = 6
    IDX_CMD_REGISTER_LENGTH_OF_REPORT_MSB = 7
    IDX_CMD_REGISTER_PAYLOAD_START = 9
    MASK_CMD_REGISTER_REPORT_TYPE = 0x30
    MASK_CMD_REGISTER_REPORT_ID = 0x0F
    
    # HID OP CODES
    OP_CODE_RESET = 0x01
    OP_CODE_GET_REPORT = 0x02
    OP_CODE_SET_REPORT = 0x03
    OP_CODE_GET_IDLE = 0x04
    OP_CODE_SET_IDLE = 0x05
    OP_CODE_GET_PROTOCOL = 0x06
    OP_CODE_SET_PROTOCOL = 0x07
    OP_CODE_SET_POWER = 0x08

    # HID SET_POWER
    IDX_CMD_REGISTER_SET_POWER_POWER_STATE = 0x2
    CMD_REGISTER_SET_POWER_STATE_SLEEP = 0x01
    CMD_REGISTER_SET_POWER_STATE_ON = 0x00

    # HID Output Register Constants
    IDX_OUT_REGISTER_MIN_LENGTH = 5
    IDX_OUT_REGISTER_LENGTH_OF_REPORT_LSB = 2
    IDX_OUT_REGISTER_LENGTH_OF_REPORT_MSB = 3
    IDX_OUT_REGISTER_REPORT_ID = 4
    IDX_OUT_REGISTER_PAYLOAD_START = 5

    # HID Descriptor Constants
    W_HID_DESC_LEN = 0x1E
    IDX_HID_DESCRIPTOR_WMAXINPUTLENGTH = 10
    
    # Reset Sentinel
    LEN_RESET_SENTINEL = 0x02
    
    # Report Types
    REPORT_TYPE_INPUT = 0x10
    REPORT_TYPE_OUTPUT = 0x20
    REPORT_TYPE_FEATURE = 0x30

    # Dictionary of known PIP HID report IDs
    REPORT_ID_DICT_PIP3 = {
        0x04: "PIP3 Command",
        0x44: "PIP3 Solicited Response",
        0x45: "PIP3 Unsolicited Report",
    }

    # Dictionary of known CFU HID output report IDs
    REPORT_ID_CFU_OUTPUT_DICT = {
        0x20: "CFU FIRMWARE_UPDATE_CONTENT",
        0x25: "CFU FIRMWARE_UPDATE_OFFER",
    }

    # Dictionary of known CFU HID input report IDs
    REPORT_ID_CFU_INPUT_DICT = {
        0x20: "CFU GET_FIRMWARE_VERSION",
        0x22: "CFU FIRMWARE_UPDATE_CONTENT",
        0x25: "CFU FIRMWARE_UPDATE_OFFER",
    }

    # Dictionary of known Non PIP HID Report IDs
    REPORT_ID_DICT_HID = {
        0x01: "Finger",
        0x02: "Pen",
        0x41: "Vendor Specific Finger",
        0x42: "Vendor Specific Pen",
    }

    # Dictionary of known HID register addresses.
    REGISTER_DICT = {
        REGISTER_ADDRESS_HID_DESCRIPTOR:    "HID Descriptor",
        REGISTER_ADDRESS_REPORT_DESCRIPTOR: "HID Report Descriptor",
        REGISTER_ADDRESS_OUTPUT:            "Output Register",
        REGISTER_ADDRESS_COMMAND:           "Command Register",
    }
    
    OPCODE_DICT = {
        OP_CODE_RESET:          "Host Initiated Reset",
        OP_CODE_GET_REPORT:     "GET_REPORT",
        OP_CODE_SET_REPORT:     "SET_REPORT",
        OP_CODE_GET_IDLE:       "GET_IDLE",
        OP_CODE_SET_IDLE:       "SET_IDLE",
        OP_CODE_GET_PROTOCOL:   "GET_PROTOCOL",
        OP_CODE_SET_PROTOCOL:   "SET_PROTOCOL",
        OP_CODE_SET_POWER:      "SET_POWER",
    }

    REPORT_TYPE_DICT = {
        REPORT_TYPE_INPUT:      " Input Report",
        REPORT_TYPE_OUTPUT:     " Output Report",
        REPORT_TYPE_FEATURE:    " Feature Report",
    }

    def __init__(self):
        PtProtocol.__init__(self)
        # Frame Data
        self.report_id = 0
        self.report_len = 0
        self.start_time = 0
        self.end_time = 0
        self.register_address = 0
        self.enable_hid_report_id_parsing = False
        self.hid_descriptor_request_active = False
        self.max_hid_rpt_len = None
        self.report_type = None

    def process_i2c_packet(self, hla_frames, packet):
        """
        All I2C processing starts here and then goes to lower level processing based on the
        packet contents.
        """
        packet_len = len(packet["data"])

        self.start_time = packet["start_time"]
        self.end_time = packet["end_time"]

        if packet_len < HID1.LEN_RESET_SENTINEL:
            return

        report_length = packet["data"][HID1.IDX_INPUT_REPORT_LEN_LSB]
        report_length += (packet["data"][HID1.IDX_INPUT_REPORT_LEN_MSB] << 8)

        if(report_length == 0x0 and packet["read"] is True):
            # HID Firmware Reset Sentinel.
            self.cmd_cmd_name = "FW Reset Sentinel"
            self.transaction_start_time = packet["start_time"]
            self.transaction_end_time = packet["end_time"]
            self.append_frame(hla_frames, "HID1", "")
            return
        if packet["write"] is True:
            self.transaction_start_time = packet["start_time"]
            self.transaction_end_time = packet["end_time"]
            self.register_address = packet["data"][HID1.IDX_REGISTER_ADDRESS_LSB]
            self.register_address += (packet["data"][HID1.IDX_REGISTER_ADDRESS_MSB] << 8)
            if packet_len == HID1.LEN_REGISTER_ADDRESS_FIELD and (self.register_address == HID1.REGISTER_ADDRESS_HID_DESCRIPTOR \
                    or self.register_address == HID1.REGISTER_ADDRESS_REPORT_DESCRIPTOR):
                self.hid_descriptor_request_active = True
                self.cmd_cmd_name = HID1.REGISTER_DICT.get(self.register_address)
                self.cmd_len = packet_len
                self.cmd_payload = "0x " + " ".join([f"{x:02X}" \
                    for x in packet["data"]])
            elif self.register_address == HID1.REGISTER_ADDRESS_OUTPUT:
                if packet_len >= HID1.IDX_OUT_REGISTER_MIN_LENGTH:
                    self.report_id = packet["data"][HID1.IDX_OUT_REGISTER_REPORT_ID]
                    self.report_len = packet["data"][HID1.IDX_OUT_REGISTER_LENGTH_OF_REPORT_LSB]
                    self.report_len += \
						(packet["data"][HID1.IDX_OUT_REGISTER_LENGTH_OF_REPORT_MSB] << 8)
                    self.cmd_len = self.report_len
                    if (self.report_id in HID1.REPORT_ID_DICT_PIP3 and
                        self.enable_hid_report_id_parsing
                    ):
                        self.cmd_cmd_name = HID1.REPORT_ID_DICT_PIP3.get(self.report_id)
                        self.cmd_payload = "0x " + " ".join([f"{x:02X}" \
                            for x in packet["data"][self.IDX_OUT_REGISTER_PAYLOAD_START:self.report_len
                                + self.IDX_OUT_REGISTER_PAYLOAD_START]])
                        self.append_frame(hla_frames, "HID1", "")
                    else:
                        self.report_type = HID1.REPORT_TYPE_OUTPUT
                        self.cmd_cmd_name = HID1.REGISTER_DICT[self.register_address]
                        self.append_frame(hla_frames, "HID1", "")
            elif self.register_address == HID1.REGISTER_ADDRESS_COMMAND:
                op_code =  packet["data"][HID1.IDX_CMD_REGISTER_OP_CODE]
                self.report_type = packet["data"][HID1.IDX_CMD_REGISTER_REPORT_TYPE] & HID1.MASK_CMD_REGISTER_REPORT_TYPE
                if packet_len >= HID1.LEN_CMD_REGISTER_MIN and op_code == HID1.OP_CODE_SET_REPORT:
                    self.report_id = packet["data"][HID1.IDX_CMD_REGISTER_REPORT_ID] & HID1.MASK_CMD_REGISTER_REPORT_ID
                    offset = 0
                    if self.report_id == HID1.MASK_CMD_REGISTER_REPORT_ID:
                        offset = 1
                        self.report_id = packet["data"][HID1.IDX_CMD_REGISTER_REPORT_ID_ALT]
                    self.report_len = packet["data"][HID1.IDX_CMD_REGISTER_LENGTH_OF_REPORT_LSB + offset]
                    self.report_len += \
						(packet["data"][HID1.IDX_CMD_REGISTER_LENGTH_OF_REPORT_MSB + offset] << 8)
                    self.cmd_payload = "0x " + " ".join([f"{x:02X}" \
                        for x in packet["data"][self.IDX_CMD_REGISTER_PAYLOAD_START + offset:self.report_len
                            + self.IDX_CMD_REGISTER_PAYLOAD_START]])
                    self.cmd_len = self.report_len
                    if (self.enable_hid_report_id_parsing):
                        if (self.report_id in HID1.REPORT_ID_DICT_PIP3):
                            self.cmd_cmd_name = (
                                f"{HID1.REPORT_ID_DICT_PIP3.get(self.report_id)} "
                                f"({HID1.REGISTER_DICT.get(self.register_address)})"
                            )
                        elif (self.report_id in HID1.REPORT_ID_CFU_OUTPUT_DICT):
                            self.cmd_cmd_name = (
                                f"{HID1.REPORT_ID_CFU_OUTPUT_DICT.get(self.report_id)}"
                        )
                    elif op_code in HID1.OPCODE_DICT:
                        self.cmd_cmd_name = HID1.OPCODE_DICT[op_code]
                        if self.report_type in HID1.REPORT_TYPE_DICT:
                            self.cmd_cmd_name += HID1.REPORT_TYPE_DICT[self.report_type]
                    else:
                        return
                    self.append_frame(hla_frames, "HID1", "")
                elif op_code in HID1.OPCODE_DICT:
                    self.cmd_cmd_name = HID1.OPCODE_DICT[op_code]
                    if self.report_type in HID1.REPORT_TYPE_DICT:
                        self.cmd_cmd_name += HID1.REPORT_TYPE_DICT[self.report_type]
                    if op_code == HID1.OP_CODE_SET_POWER:
                        power_state = packet["data"][HID1.IDX_CMD_REGISTER_SET_POWER_POWER_STATE]
                        if power_state == HID1.CMD_REGISTER_SET_POWER_STATE_SLEEP:
                            self.cmd_cmd_name += " SLEEP"
                        elif power_state == HID1.CMD_REGISTER_SET_POWER_STATE_ON:
                            self.cmd_cmd_name += " ON"
                    self.append_frame(hla_frames, "HID1", "")
        elif (packet["read"] is True and packet_len >= HID1.IDX_INPUT_REPORT_MIN_LENGTH):
            self.transaction_end_time = packet["end_time"]
            if self.hid_descriptor_request_active:
                if self.cmd_cmd_name == HID1.REGISTER_DICT[self.REGISTER_ADDRESS_HID_DESCRIPTOR]:
                    self.debug("Updating Max Input Length")
                    self.update_max_hid_input_length(packet)
                self.rsp_len = packet_len
                self.rsp_payload = "0x " + " ".join([f"{x:02X}" \
                            for x in packet["data"]])
                self.append_frame(hla_frames, "HID1", "")
                self.hid_descriptor_request_active = False
                return
            if (packet_len < report_length):
                return
            self.transaction_start_time = packet["start_time"]
            self.rsp_len = packet["data"][HID1.IDX_INPUT_REPORT_LEN_LSB]
            self.rsp_len += (packet["data"][HID1.IDX_INPUT_REPORT_LEN_MSB] << 8)
            report_id = packet["data"][HID1.IDX_INPUT_REPORT_ID]
            if packet_len >= self.IDX_INPUT_REPORT_PAYLOAD_START:
                self.rsp_payload = "0x " + " ".join([f"{x:02X}" \
                    for x in packet["data"][self.IDX_INPUT_REPORT_PAYLOAD_START:]])
            if (self.max_hid_rpt_len is not None and report_length > self.max_hid_rpt_len):
                self.cmd_cmd_name = ""
                self.append_frame(hla_frames, "HID1 Error", \
                    f'Report Length {hex(report_length)} > {hex(self.max_hid_rpt_len)} MaxInputLength')
                return
            if report_id in HID1.REPORT_ID_DICT_PIP3:
                if self.enable_hid_report_id_parsing:
                    self.cmd_cmd_name = HID1.REPORT_ID_DICT_PIP3.get(report_id)
                    self.append_frame(hla_frames, "HID1", "")
                elif self.report_type in HID1.REPORT_TYPE_DICT:
                    self.cmd_cmd_name = \
                        "Feature Report" if self.report_type == HID1.REPORT_TYPE_FEATURE else "Input Report"
                    self.append_frame(hla_frames, "HID1", "")
            elif report_id in HID1.REPORT_ID_CFU_INPUT_DICT:
                if self.enable_hid_report_id_parsing:
                    self.cmd_cmd_name = HID1.REPORT_ID_CFU_INPUT_DICT.get(report_id)
                    self.append_frame(hla_frames, "HID1", "")
                elif self.report_type in HID1.REPORT_TYPE_DICT:
                        self.cmd_cmd_name = \
                            "Feature Report" if self.report_type == HID1.REPORT_TYPE_FEATURE else "Input Report"
                        self.append_frame(hla_frames, "HID1", "")
            elif report_id in HID1.REPORT_ID_DICT_HID:
                self.cmd_cmd_name = HID1.REPORT_ID_DICT_HID.get(report_id)
                self.append_frame(hla_frames, "HID1", "")
            else:
                self.debug(f'Unknown HID packet {report_id}.')

    def update_max_hid_input_length(self, packet: dict) -> None:
        """
        Update the maximum HID input report length based on wMaxInputLength from the HID Descriptor.
        """
        if len(packet["data"]) == HID1.W_HID_DESC_LEN:
            self.max_hid_rpt_len = packet["data"][HID1.IDX_HID_DESCRIPTOR_WMAXINPUTLENGTH] \
                + (packet["data"][HID1.IDX_HID_DESCRIPTOR_WMAXINPUTLENGTH + 1] << 8)
            self.debug(f'Updating Max Hid Report Length to {self.max_hid_rpt_len}')
        else:
            self.debug(f'Invalid HID Descriptor Length {len(packet["data"])} != {HID1.W_HID_DESC_LEN}')
